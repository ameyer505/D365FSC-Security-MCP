using System.Net.Http.Headers;
using System.Text.Json;
using Microsoft.Identity.Client;
using D365McpServer.Models;
using Microsoft.Extensions.Logging;

namespace D365McpServer.Services;

public class D365ODataService
{
    private readonly HttpClient _httpClient;
    private readonly D365Config _config;
    private readonly ILogger<D365ODataService> _logger;
    private readonly IConfidentialClientApplication _msalClient;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    public D365ODataService(HttpClient httpClient, D365Config config, ILogger<D365ODataService> logger)
    {
        _httpClient = httpClient;
        _config = config;
        _logger = logger;

        _msalClient = ConfidentialClientApplicationBuilder
            .Create(_config.ClientId)
            .WithClientSecret(_config.ClientSecret)
            .WithAuthority($"https://login.microsoftonline.com/{_config.TenantId}")
            .Build();
    }

    private async Task<string> GetAccessTokenAsync()
    {
        var scopes = new[] { $"{_config.ResourceUrl.TrimEnd('/')}/.default" };
        var result = await _msalClient.AcquireTokenForClient(scopes).ExecuteAsync();
        return result.AccessToken;
    }

    public async Task<List<T>> QueryAsync<T>(string odataPath)
    {
        var token = await GetAccessTokenAsync();

        var request = new HttpRequestMessage(HttpMethod.Get,
            $"{_config.ODataBaseUrl}/{odataPath.TrimStart('/')}");

        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        request.Headers.Add("OData-MaxVersion", "4.0");
        request.Headers.Add("OData-Version", "4.0");
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

        _logger.LogDebug("OData GET {Url}", request.RequestUri);

        var response = await _httpClient.SendAsync(request);
        response.EnsureSuccessStatusCode();

        var json = await response.Content.ReadAsStringAsync();
        var result = JsonSerializer.Deserialize<ODataResponse<T>>(json, JsonOptions);
        return result?.Value ?? new List<T>();
    }

    public async Task<List<D365User>> GetUsersAsync(bool enabledOnly = true)
    {
        var filters = new List<string>();
        if (enabledOnly) filters.Add("Enabled eq true");

        var filter = filters.Any() ? $"$filter={string.Join(" and ", filters)}&" : string.Empty;
        return await QueryAsync<D365User>(
            $"SystemUsers?{filter}$select=UserId,UserName,NetworkAlias,Email,Enabled,Company");
    }

    public async Task<List<D365SecurityRole>> GetSecurityRolesAsync()
    {
        return await QueryAsync<D365SecurityRole>(
            "SecurityRoles?$select=AotName,Name,Description&$top=1000");
    }

    public async Task<List<D365UserRoleAssignment>> GetUserRoleAssignmentsAsync(string userId)
    {
        var encodedId = Uri.EscapeDataString(userId);
        return await QueryAsync<D365UserRoleAssignment>(
            $"SecurityUserRoles?$filter=UserId eq '{encodedId}'&$select=UserId,SecurityRoleName,SecurityRoleAotName,IsAssignedDirectly&$top=500");
    }

        public async Task<List<D365UserRoleAssignment>> GetUserRoleAssignmentsAsync()
    {
        return await QueryAsync<D365UserRoleAssignment>(
            $"SecurityUserRoles?$select=UserId,SecurityRoleName,SecurityRoleAotName,IsAssignedDirectly");
    }

    public async Task<string> RunRawODataQueryAsync(string odataPath)
    {
        var token = await GetAccessTokenAsync();

        var request = new HttpRequestMessage(HttpMethod.Get,
            $"{_config.ODataBaseUrl}/{odataPath.TrimStart('/')}");

        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        request.Headers.Add("OData-MaxVersion", "4.0");
        request.Headers.Add("OData-Version", "4.0");
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

        var response = await _httpClient.SendAsync(request);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadAsStringAsync();
    }
}
