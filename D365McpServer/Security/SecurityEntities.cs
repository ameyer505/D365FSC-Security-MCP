namespace D365McpServer.Security;

/// <summary>
/// The native F&amp;SC security data entities this server understands. These are the same entities used in the
/// "AI Test" data management export (SystemUserEntity, SystemSecurityRoleEntity, etc.).
/// OData entity-set names are discovered at runtime (they can differ from the DMF entity names), validated by
/// probing for the fields we rely on, and can be overridden in configuration under D365:EntitySets.
/// </summary>
public sealed record SecurityEntityDefinition(
    string Key,
    string DmfEntityName,
    string DisplayName,
    string[] CandidateSetNames,
    string[] DiscoveryKeywords,
    string[] RequiredFields,
    string[] ForbiddenFields,
    string Description);

public static class SecurityEntities
{
    public static readonly SecurityEntityDefinition Users = new(
        "Users", "SystemUserEntity", "User information",
        ["SystemUsers"],
        ["SystemUser"],
        ["UserId", "UserName"], [],
        "D365 user accounts: UserId, UserName (display name), Email, Enabled, Company, AccountType, NetworkDomain, ExternalUser.");

    public static readonly SecurityEntityDefinition UserRoleAssociations = new(
        "UserRoleAssociations", "SystemSecurityUserRoleAssociationEntity", "Security user role association",
        ["SecurityUserRoleAssociations", "SystemSecurityUserRoleAssociations", "SecurityUserRoleAssociation"],
        ["UserRoleAssociation"],
        ["UserId", "SecurityRoleIdentifier"], [],
        "Which roles are assigned to which users: UserId, SecurityRoleIdentifier, SecurityRoleName, AssignmentMode (Manual/Automatic), AssignmentStatus (Enabled/Disabled).");

    public static readonly SecurityEntityDefinition Roles = new(
        "Roles", "SystemSecurityRoleEntity", "System Security Role",
        ["SecurityRoles", "SystemSecurityRoles", "SystemSecurityRole"],
        ["SecurityRole"],
        ["SecurityRoleIdentifier", "UserLicenseType"], ["SecurityDutyIdentifier", "SecurityPrivilegeIdentifier", "UserId"],
        "Role catalog: SecurityRoleIdentifier (AOT name, or GUID for roles created in the Security configuration form), SecurityRoleName, Description, UserLicenseType, AccessToSensitiveData, ContextString.");

    public static readonly SecurityEntityDefinition SubRoles = new(
        "SubRoles", "SystemSecuritySubRoleEntityV2", "System Security Sub Role V2",
        ["SecuritySubRolesV2", "SystemSecuritySubRolesV2", "SecuritySubRoles", "SystemSecuritySubRoles"],
        ["SubRole"],
        ["SecurityRoleIdentifier", "SecuritySubRoleIdentifier"], [],
        "Role-in-role nesting: SecurityRoleIdentifier (parent) -> SecuritySubRoleIdentifier (child). Nesting can be multiple levels deep.");

    public static readonly SecurityEntityDefinition RoleDuties = new(
        "RoleDuties", "SystemSecurityRoleDutyEntity", "System Security Role Duty",
        ["SecurityRoleDuties", "SystemSecurityRoleDuties", "SecurityRoleDuty"],
        ["RoleDut"],
        ["SecurityRoleIdentifier", "SecurityDutyIdentifier"], ["SecurityPrivilegeIdentifier"],
        "Duties per role: SecurityRoleIdentifier, SecurityRoleName, SecurityDutyIdentifier, SecurityDutyName.");

    public static readonly SecurityEntityDefinition RolePrivileges = new(
        "RolePrivileges", "SystemSecurityPrivilegeEntity", "System Security Privilege",
        ["SecurityPrivileges", "SystemSecurityPrivileges", "SecurityRolePrivileges"],
        ["Privilege"],
        ["SecurityRoleIdentifier", "SecurityPrivilegeIdentifier"], ["SecurityDutyIdentifier"],
        "Privileges per role (flattened through duties): SecurityRoleIdentifier, SecurityRoleName, SecurityPrivilegeIdentifier, SecurityPrivilegeName. Large: always filter by role or privilege.");

    public static readonly SecurityEntityDefinition RolePermissions = new(
        "RolePermissions", "SystemSecurityPermissionEntity", "System Security Permissions",
        ["SecurityPermissions", "SystemSecurityPermissions", "SecurityRolePermissions"],
        ["Permission"],
        ["SecurityRoleIdentifier", "ResourceName"], [],
        "Effective object-level permissions per role: ResourceName, ResourceType, Read/Update/Create/Delete/Correct/Invoke access, UserLicenseType. Very large: always filter by role or resource.");

    public static readonly SecurityEntityDefinition SodRules = new(
        "SodRules", "SystemSegregationOfDutiesRuleEntity", "Security segregation of duties rule",
        ["SegregationOfDutiesRules", "SystemSegregationOfDutiesRules", "SecuritySegregationOfDutiesRules"],
        ["SegregationOfDut", "Rule"],
        ["FirstSecurityDutyIdentifier", "SecondSecurityDutyIdentifier"], [],
        "The environment's own SoD rules (System administration > Security > Segregation of duties): Name, First/Second duty, Severity, Risk, Mitigation, ValidFrom/ValidTo.");

    public static readonly SecurityEntityDefinition SodConflicts = new(
        "SodConflicts", "SystemSegregationOfDutiesConflictEntity", "Security segregation of duties conflict",
        ["SegregationOfDutiesConflicts", "SystemSegregationOfDutiesConflicts", "SecuritySegregationOfDutiesConflicts"],
        ["SegregationOfDut", "Conflict"],
        ["ExistingDutyIdentifier", "NewDutyIdentifier"], [],
        "Logged SoD conflicts (Segregation of duties conflicts form): rule, User, existing vs new role/duty, ReasonForOverride, Resolution.");

    public static readonly IReadOnlyList<SecurityEntityDefinition> All =
        [Users, UserRoleAssociations, Roles, SubRoles, RoleDuties, RolePrivileges, RolePermissions, SodRules, SodConflicts];
}
