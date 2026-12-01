using System.Net;
using D365McpServer.Configuration;
using Microsoft.Extensions.Logging;

namespace D365McpServer.OData;

/// <summary>
/// Retries idempotent GETs on D365 priority-based throttling (429) and transient gateway errors,
/// honouring the Retry-After header that F&amp;SC sends when it throttles.
/// </summary>
public sealed class ThrottlingRetryHandler : DelegatingHandler
{
    private readonly int _maxRetries;
    private readonly ILogger<ThrottlingRetryHandler> _logger;

    public ThrottlingRetryHandler(D365Options options, ILogger<ThrottlingRetryHandler> logger)
    {
        _maxRetries = Math.Max(0, options.MaxRetries);
        _logger = logger;
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        for (int attempt = 0; ; attempt++)
        {
            HttpResponseMessage response;
            try
            {
                response = await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
            }
            catch (HttpRequestException ex) when (attempt < _maxRetries && request.Method == HttpMethod.Get)
            {
                var wait = Backoff(attempt);
                _logger.LogWarning(ex, "Transient network error calling D365; retrying in {Delay}", wait);
                await Task.Delay(wait, cancellationToken).ConfigureAwait(false);
                continue;
            }

            if (attempt >= _maxRetries || request.Method != HttpMethod.Get || !IsTransient(response.StatusCode))
                return response;

            var delay = RetryAfter(response) ?? Backoff(attempt);
            _logger.LogWarning("D365 returned {Status}; retry {Attempt}/{Max} in {Delay}",
                (int)response.StatusCode, attempt + 1, _maxRetries, delay);
            response.Dispose();
            await Task.Delay(delay, cancellationToken).ConfigureAwait(false);
        }
    }

    private static bool IsTransient(HttpStatusCode status) =>
        status is HttpStatusCode.TooManyRequests or HttpStatusCode.BadGateway
               or HttpStatusCode.ServiceUnavailable or HttpStatusCode.GatewayTimeout;

    private static TimeSpan? RetryAfter(HttpResponseMessage response)
    {
        var ra = response.Headers.RetryAfter;
        if (ra?.Delta is { } delta) return Clamp(delta);
        if (ra?.Date is { } date) return Clamp(date - DateTimeOffset.UtcNow);
        return null;
    }

    private static TimeSpan Backoff(int attempt) =>
        TimeSpan.FromMilliseconds(Math.Min(30_000, 1000 * Math.Pow(2, attempt)) + Random.Shared.Next(0, 250));

    private static TimeSpan Clamp(TimeSpan t) =>
        t < TimeSpan.FromMilliseconds(500) ? TimeSpan.FromMilliseconds(500)
        : t > TimeSpan.FromSeconds(60) ? TimeSpan.FromSeconds(60) : t;
}
