namespace D365McpServer.Models;

public class D365Config
{
    public string TenantId { get; set; } = string.Empty;
    public string ClientId { get; set; } = string.Empty;
    public string ClientSecret { get; set; } = string.Empty;
    public string ResourceUrl { get; set; } = string.Empty;
    public string ApiVersion { get; set; } = "7.0";

    public string ODataBaseUrl => $"{ResourceUrl.TrimEnd('/')}/data";
}
