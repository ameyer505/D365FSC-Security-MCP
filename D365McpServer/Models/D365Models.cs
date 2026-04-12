namespace D365McpServer.Models;

public class ODataResponse<T>
{
    public List<T> Value { get; set; } = new();
}

public class D365User
{
    public string UserId { get; set; } = string.Empty;
    public string UserName { get; set; } = string.Empty;
    public string NetworkAlias { get; set; } = string.Empty;
    public string Email { get; set; } = string.Empty;
    public bool Enabled { get; set; }
    public string Company { get; set; } = string.Empty;
}

public class D365SecurityRole
{
    public string AotName { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
}

public class D365UserRoleAssignment
{
    public string UserId { get; set; } = string.Empty;
    public string SecurityRoleName { get; set; } = string.Empty;
    public string SecurityRoleAotName { get; set; } = string.Empty;
    public bool IsAssignedDirectly { get; set; }
}
