using System.ComponentModel;
using System.Text.Json;
using ModelContextProtocol.Server;
using D365McpServer.Services;

namespace D365McpServer.Tools;

[McpServerToolType]
public class D365SecurityTools
{
    private readonly D365ODataService _odataService;

    public D365SecurityTools(D365ODataService odataService)
    {
        _odataService = odataService;
    }

    [McpServerTool, Description(
        "Retrieves D365 F&SC system users. Returns UserId, UserName, NetworkAlias, Email, " +
        "Enabled status, and Company. Use this to get the list of users before querying " +
        "their role assignments. Optionally limit to enabled users only.")]
    public async Task<string> GetUsers(
        [Description("When true, only returns enabled/active users. Defaults to true.")]
        bool enabledOnly = true)
    {
        var users = await _odataService.GetUsersAsync(enabledOnly);
        return JsonSerializer.Serialize(new { count = users.Count, users },
            new JsonSerializerOptions { WriteIndented = true });
    }

    [McpServerTool, Description(
        "Retrieves all security roles defined in the D365 F&SC environment. " +
        "Returns the AOT name (technical identifier), display name, and description for each role. " +
        "Call this ONCE at the start of a session - the role catalog does not change frequently.")]
    public async Task<string> GetSecurityRoles()
    {
        var roles = await _odataService.GetSecurityRolesAsync();
        return JsonSerializer.Serialize(new { count = roles.Count, roles },
            new JsonSerializerOptions { WriteIndented = true });
    }

    [McpServerTool, Description(
        "Retrieves all security role assignments for a specific D365 F&SC user. " +
        "Returns the roles assigned to the user, including whether each role was assigned " +
        "directly or inherited. Pass the UserId (network alias) from the GetUsers tool.")]
    public async Task<string> GetUserRoleAssignments(
        [Description("The D365 UserId (network alias) to retrieve role assignments for. " +
                     "Example: 'jsmith@contoso.com'")]
        string userId)
    {
        if (string.IsNullOrWhiteSpace(userId))
            return JsonSerializer.Serialize(new { error = "userId is required" });

        var assignments = await _odataService.GetUserRoleAssignmentsAsync(userId);
        return JsonSerializer.Serialize(new { userId, roleCount = assignments.Count, assignments },
            new JsonSerializerOptions { WriteIndented = true });
    }

        [McpServerTool, Description(
        "Retrieves all security role assignments for all D365 F&SC users. " +
        "Returns the roles assigned to the each user, including whether each role was assigned " +
        "directly or inherited. This can be a large dataset in environments with many users, so use with caution.")]
    public async Task<string> GetUserRoleAssignments()
    {
        var assignments = await _odataService.GetUserRoleAssignmentsAsync();
        return JsonSerializer.Serialize(new { assignments },
            new JsonSerializerOptions { WriteIndented = true });
    }

    [McpServerTool, Description(
        "Executes an arbitrary OData query against the D365 F&SC data endpoint. " +
        "Use this for ad-hoc queries or entities not covered by the other tools. " +
        "Provide the path and query string after '/data/', e.g.: " +
        "'SecurityUserRoles?$filter=SecurityRoleAotName eq \\'SystemAdministrator\\'&$top=50'. " +
        "Returns raw JSON from the OData endpoint.")]
    public async Task<string> RunODataQuery(
        [Description("The OData path and query string, relative to the /data/ endpoint.")]
        string odataPath)
    {
        if (string.IsNullOrWhiteSpace(odataPath))
            return JsonSerializer.Serialize(new { error = "odataPath is required" });

        try
        {
            return await _odataService.RunRawODataQueryAsync(odataPath);
        }
        catch (HttpRequestException ex)
        {
            return JsonSerializer.Serialize(new { error = $"OData query failed: {ex.Message}", odataPath });
        }
    }
}
