using D365McpServer.OData;
using ModelContextProtocol;

namespace D365McpServer.Tools;

/// <summary>
/// Converts D365/OData failures into <see cref="McpException"/> so the model receives an actionable error
/// (isError: true with the message) instead of a generic "an error occurred" result.
/// </summary>
internal static class ToolGuard
{
    public static async Task<T> RunAsync<T>(Func<Task<T>> action)
    {
        try
        {
            return await action().ConfigureAwait(false);
        }
        catch (McpException)
        {
            throw;
        }
        catch (D365ODataException ex)
        {
            throw new McpException(ex.Message);
        }
        catch (ArgumentException ex)
        {
            throw new McpException(ex.Message);
        }
        catch (HttpRequestException ex)
        {
            throw new McpException($"Could not reach the D365 environment: {ex.Message}");
        }
        catch (TaskCanceledException ex) when (ex.InnerException is TimeoutException)
        {
            throw new McpException("The D365 request timed out. Narrow the query (filter by role/resource) or raise D365:RequestTimeoutSeconds.");
        }
        catch (Exception ex) when (ex.GetType().Name is "AuthenticationFailedException" or "CredentialUnavailableException")
        {
            throw new McpException($"Authentication to Microsoft Entra ID failed: {ex.Message.Split('\n')[0]}");
        }
    }

    public static int Clamp(int value, int min, int max) => Math.Min(Math.Max(value, min), max);
}
