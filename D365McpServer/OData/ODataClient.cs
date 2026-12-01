using System.Net.Http.Headers;
using System.Text.Json;
using D365McpServer.Auth;
using D365McpServer.Configuration;
using Microsoft.Extensions.Logging;

namespace D365McpServer.OData;

public sealed record ODataResult(IReadOnlyList<ODataRow> Rows, long? TotalCount, bool Truncated);

/// <summary>
/// Thin, read-only OData client for the D365 F&amp;SC /data endpoint: bearer auth, server-driven paging,
/// row caps, and friendly errors. Only ever issues GET requests.
/// </summary>
public sealed class ODataClient
{
    private readonly HttpClient _http;
    private readonly D365Options _options;
    private readonly D365TokenProvider _tokens;
    private readonly ILogger<ODataClient> _logger;

    public ODataClient(D365Options options, D365TokenProvider tokens, ThrottlingRetryHandler retryHandler, ILogger<ODataClient> logger)
    {
        _options = options;
        _tokens = tokens;
        _logger = logger;

        // Singleton client; PooledConnectionLifetime keeps DNS changes (e.g. environment moves) from going stale.
        retryHandler.InnerHandler = new SocketsHttpHandler
        {
            PooledConnectionLifetime = TimeSpan.FromMinutes(10),
            AutomaticDecompression = System.Net.DecompressionMethods.All
        };
        _http = new HttpClient(retryHandler)
        {
            Timeout = TimeSpan.FromSeconds(Math.Max(10, options.RequestTimeoutSeconds))
        };
    }

    public Uri DataUri => _options.DataUri;

    /// <summary>Queries an entity set, following @odata.nextLink until exhausted or <paramref name="maxRows"/> is reached.</summary>
    public async Task<ODataResult> QueryAsync(string entitySet, ODataQuery query, int? maxRows, CancellationToken ct)
    {
        int cap = Math.Min(maxRows ?? _options.MaxRowsPerQuery, _options.MaxRowsPerQuery);
        var rows = new List<ODataRow>();
        long? total = null;
        bool truncated = false;

        string? next = entitySet + query.ToQueryString();
        bool first = true;

        while (next is not null)
        {
            using var doc = await GetJsonAsync(next, isAbsolute: !first, ct).ConfigureAwait(false);
            first = false;
            var root = doc.RootElement;

            if (total is null && root.TryGetProperty("@odata.count", out var countEl) && countEl.TryGetInt64(out var c))
                total = c;

            if (root.TryGetProperty("value", out var value) && value.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in value.EnumerateArray())
                {
                    if (rows.Count >= cap) { truncated = true; break; }
                    rows.Add(new ODataRow(item));
                }
            }

            if (truncated) break;

            next = root.TryGetProperty("@odata.nextLink", out var nl) ? nl.GetString() : null;
            if (next is not null && rows.Count >= cap) { truncated = true; break; }
        }

        return new ODataResult(rows, total, truncated);
    }

    /// <summary>Returns the entity set names published in the OData service document (GET /data/).</summary>
    public async Task<IReadOnlyList<string>> GetEntitySetNamesAsync(CancellationToken ct)
    {
        using var doc = await GetJsonAsync(string.Empty, isAbsolute: false, ct).ConfigureAwait(false);
        var names = new List<string>();
        if (doc.RootElement.TryGetProperty("value", out var value))
        {
            foreach (var item in value.EnumerateArray())
            {
                bool isEntitySet = !item.TryGetProperty("kind", out var k) || k.GetString() == "EntitySet";
                if (isEntitySet && item.TryGetProperty("name", out var n) && n.GetString() is { } name)
                    names.Add(name);
            }
        }
        return names;
    }

    /// <summary>Raw GET for the power-user tool. Returns the response body, truncated to <paramref name="maxChars"/>.</summary>
    public async Task<(string Body, bool Truncated)> GetRawAsync(string relativePathAndQuery, int maxChars, CancellationToken ct)
    {
        using var request = await CreateRequestAsync(new Uri(DataUri, relativePathAndQuery), ct).ConfigureAwait(false);
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
            throw await D365ODataException.FromResponseAsync(response, relativePathAndQuery, ct).ConfigureAwait(false);

        await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var reader = new StreamReader(stream);
        var buffer = new char[maxChars + 1];
        int read = await reader.ReadBlockAsync(buffer, ct).ConfigureAwait(false);
        return read > maxChars ? (new string(buffer, 0, maxChars), true) : (new string(buffer, 0, read), false);
    }

    private async Task<JsonDocument> GetJsonAsync(string pathOrUrl, bool isAbsolute, CancellationToken ct)
    {
        Uri uri;
        if (isAbsolute)
        {
            uri = new Uri(pathOrUrl, UriKind.Absolute);
            // Never send our bearer token anywhere other than the configured environment.
            if (!string.Equals(uri.Host, DataUri.Host, StringComparison.OrdinalIgnoreCase) || uri.Scheme != Uri.UriSchemeHttps)
                throw new InvalidOperationException($"Refusing to follow nextLink to a different host: {uri.Host}");
        }
        else
        {
            uri = new Uri(DataUri, pathOrUrl);
        }

        using var request = await CreateRequestAsync(uri, ct).ConfigureAwait(false);
        _logger.LogDebug("OData GET {Url}", uri);

        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
            throw await D365ODataException.FromResponseAsync(response, uri.PathAndQuery, ct).ConfigureAwait(false);

        await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        return await JsonDocument.ParseAsync(stream, cancellationToken: ct).ConfigureAwait(false);
    }

    private async Task<HttpRequestMessage> CreateRequestAsync(Uri uri, CancellationToken ct)
    {
        var token = await _tokens.GetTokenAsync(ct).ConfigureAwait(false);
        var request = new HttpRequestMessage(HttpMethod.Get, uri);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        request.Headers.Add("OData-MaxVersion", "4.0");
        request.Headers.Add("OData-Version", "4.0");
        request.Headers.Add("Prefer", $"odata.maxpagesize={_options.PageSize}");
        return request;
    }
}
