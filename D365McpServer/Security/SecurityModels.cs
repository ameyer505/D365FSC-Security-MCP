using System.ComponentModel;

namespace D365McpServer.Security;

// Records returned by tools. Property names become the JSON shape (camelCase) and the MCP output schema.

public sealed record UserInfo(
    string UserId,
    string UserName,
    string Email,
    string Alias,
    bool Enabled,
    string Company,
    string AccountType,
    string NetworkDomain,
    bool ExternalUser);

public sealed record RoleInfo(
    [property: Description("Role AOT name, or a GUID for roles created in the Security configuration form. -SYSADMIN- is System administrator.")]
    string Identifier,
    string Name,
    string Description,
    [property: Description("License type declared on the role (e.g. Enterprise, Activity, Universal, None).")]
    string LicenseType,
    bool AccessToSensitiveData,
    string ContextString);

public sealed record RoleAssignment(
    string UserId,
    string RoleIdentifier,
    string RoleName,
    [property: Description("Manual or Automatic (rule-based) assignment.")]
    string AssignmentMode,
    [property: Description("Enabled or Disabled.")]
    string AssignmentStatus);

public sealed record SubRoleLink(string ParentRoleIdentifier, string ParentRoleName, string SubRoleIdentifier, string SubRoleName);

public sealed record RoleDuty(string RoleIdentifier, string RoleName, string DutyIdentifier, string DutyName);

/// <summary>Compact duty reference; ViaRole is set only when the duty comes from a sub-role rather than the role itself.</summary>
public sealed record DutyRef(string DutyIdentifier, string DutyName, string ViaRole = "");

public sealed record PrivilegeRef(string PrivilegeIdentifier, string PrivilegeName, string ViaRole = "");

public sealed record RolePrivilege(string RoleIdentifier, string RoleName, string PrivilegeIdentifier, string PrivilegeName);

public sealed record RolePermission(
    string RoleIdentifier,
    string RoleName,
    string ResourceName,
    string ResourceType,
    string ReadAccess,
    string UpdateAccess,
    string CreateAccess,
    string DeleteAccess,
    string CorrectAccess,
    string InvokeAccess,
    string LicenseType)
{
    /// <summary>Highest access type this row grants ("None" if it only denies or is unset).</summary>
    public string HighestAccess => AccessLevels.Highest(this);

    /// <summary>Resource name without the data entity channel prefix (1$ / 2$).</summary>
    public string BaseResourceName => AccessLevels.SplitResourceName(ResourceName).BaseName;

    /// <summary>For data entities: "Data services (OData)" or "Data management (DMF)"; otherwise empty.</summary>
    public string Channel => AccessLevels.SplitResourceName(ResourceName).Channel;

    public bool HasDeny => AccessLevels.DeniedTypes(this).Count > 0;
}

/// <summary>Compact permission row for single-role listings.</summary>
public sealed record PermissionRef(
    string ResourceName,
    string ResourceType,
    [property: Description("For data entities: Data services (OData) or Data management (DMF). Empty for other resource types.")]
    string Channel,
    string HighestAccess,
    [property: Description("Access types set to Grant, e.g. 'Read, Update, Create, Delete'.")]
    string Grants,
    [property: Description("Access types set to Deny. A Deny overrides grants from every other role the user holds.")]
    string Denies,
    string LicenseType)
{
    public static PermissionRef From(RolePermission p) => new(
        p.BaseResourceName, p.ResourceType, p.Channel, p.HighestAccess,
        string.Join(", ", AccessLevels.Ordered.Where(AccessLevels.GrantedTypes(p).Contains)),
        string.Join(", ", AccessLevels.Ordered.Where(AccessLevels.DeniedTypes(p).Contains)),
        p.LicenseType);
}

public sealed record SodRule(
    string Name,
    string FirstDutyIdentifier,
    string FirstDutyName,
    string SecondDutyIdentifier,
    string SecondDutyName,
    string Severity,
    string Risk,
    string Mitigation,
    [property: Description("ISO 8601, or empty when unknown.")]
    string ValidFrom,
    [property: Description("ISO 8601, or empty when unknown.")]
    string ValidTo,
    bool IsActive);

public sealed record SodConflict(
    string RuleName,
    string UserId,
    string ExistingRoleIdentifier,
    string ExistingRoleName,
    string ExistingDutyIdentifier,
    string ExistingDutyName,
    string NewRoleIdentifier,
    string NewRoleName,
    string NewDutyIdentifier,
    string NewDutyName,
    string AssignmentMode,
    string ReasonForOverride,
    string Resolution);

/// <summary>A role a user effectively holds, either directly assigned or inherited as a sub-role.</summary>
public sealed record EffectiveRole(
    string RoleIdentifier,
    string RoleName,
    string LicenseType,
    [property: Description("'direct' or the chain it was inherited through, e.g. 'SYSTEMUSER > FLOWPOWERUSERROLE'.")]
    string Source);
