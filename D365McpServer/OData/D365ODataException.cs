using System.Net;
using System.Text.Json;

namespace D365McpServer.OData;

/// <summary>Raised for non-success OData responses. The message is safe to surface to the model (no tokens/headers).</summary>
public sealed class D365ODataException : Exception
{
    public D365ODataException(HttpStatusCode status, string message, string? relativeUrl)
        : base(message)
    {
        StatusCode = status;
        RelativeUrl = relativeUrl;
    }

    public HttpStatusCode StatusCode { get; }
    public string? RelativeUrl { get; }

    public static async Task<D365ODataException> FromResponseAsync(HttpResponseMessage response, string relativeUrl, CancellationToken ct)
    {
        string body = string.Empty;
        try { body = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false); } catch { /* best effort */ }

        string detail = ExtractODataError(body) ?? Truncate(body, 400);
        string hint = response.StatusCode switch
        {
            HttpStatusCode.Unauthorized =>
                " Check the app registration is added under System administration > Setup > Microsoft Entra applications and mapped to a D365 user.",
            HttpStatusCode.Forbidden =>
                " The mapped D365 user lacks access to this data entity. Grant the entity's 'View' privilege (e.g. via a read-only security reviewer role).",
            HttpStatusCode.NotFound =>
                " The entity set name may differ in this environment. Run discover_entity_sets and set D365:EntitySets overrides if needed.",
            HttpStatusCode.TooManyRequests =>
                " D365 priority-based throttling kicked in; retries were exhausted. Narrow the query or try again shortly.",
            _ => string.Empty
        };

        return new D365ODataException(response.StatusCode,
            $"D365 OData request failed ({(int)response.StatusCode} {response.ReasonPhrase}): {detail}{hint}",
            relativeUrl);
    }

    private static string? ExtractODataError(string body)
    {
        if (string.IsNullOrWhiteSpace(body)) return null;
        try
        {
            using var doc = JsonDocument.Parse(body);
            if (!doc.RootElement.TryGetProperty("error", out var err)) return null;
            var msg = err.TryGetProperty("message", out var m) ? m.GetString() : null;
            if (err.TryGetProperty("innererror", out var inner) &&
                inner.TryGetProperty("message", out var im) &&
                im.GetString() is { Length: > 0 } innerMsg && innerMsg != msg)
            {
                msg = $"{msg} ({Truncate(innerMsg, 300)})";
            }
            return msg;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static string Truncate(string s, int max) => s.Length <= max ? s : s[..max] + "…";
}
