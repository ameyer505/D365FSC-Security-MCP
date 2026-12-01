using System.ComponentModel;
using D365McpServer.Security;
using ModelContextProtocol;
using ModelContextProtocol.Server;

namespace D365McpServer.Tools;

public sealed record RoleListItem(
    string Identifier,
    string Name,
    string LicenseType,
    bool AccessToSensitiveData,
    int DirectlyAssignedUsers,
    int SubRoleCount,
    string Description);

public sealed record RoleListResult(int TotalMatches, int Returned, IReadOnlyList<RoleListItem> Roles);

public sealed record RoleDetails(
    RoleInfo Role,
    bool IsSystemAdministrator,
    [property: Description("Roles that contain this role as a sub-role (users of those roles inherit it).")]
    IReadOnlyList<string> ParentRoles,
    [property: Description("Nested sub-roles with their inheritance chain.")]
    IReadOnlyList<EffectiveRole> SubRoles,
    int DirectDutyCount,
    int EffectiveDutyCount,
    [property: Description("Duties (direct and inherited); empty unless includeDuties=true. ViaRole is set when inherited from a sub-role.")]
    IReadOnlyList<DutyRef> Duties,
    int DirectlyAssignedEnabledUsers,
    IReadOnlyList<RoleAssignment> Assignments,
    IReadOnlyList<string> Notes);

public sealed record PrivilegeListResult(
    string RoleIdentifier,
    string RoleName,
    [property: Description("Distinct privileges matched (before applying top).")]
    int TotalPrivileges,
    int Returned,
    [property: Description("True if retrieval hit maxRows, so TotalPrivileges may be understated.")]
    bool Truncated,
    IReadOnlyList<PrivilegeRef> Privileges);

public sealed record PermissionTypeSummary(
    string ResourceType,
    int Resources,
    IReadOnlyDictionary<string, int> ByHighestAccess,
    [property: Description("Rows with at least one explicit Deny (overrides grants from the user's other roles).")]
    int WithDeny);

public sealed record PermissionListResult(
    string RoleIdentifier,
    string RoleName,
    [property: Description("Permission rows matched (the summary covers all of them).")]
    int TotalRows,
    int Returned,
    [property: Description("True if retrieval hit maxRows, so totals/summary may be understated.")]
    bool Truncated,
    IReadOnlyList<PermissionTypeSummary> Summary,
    IReadOnlyList<PermissionRef> Permissions);

[McpServerToolType]
public sealed class RoleTools(SecurityDataService data, SecurityAnalysisService analysis)
{
    [McpServerTool(Name = "list_security_roles", Title = "List security roles",
        ReadOnly = true, Idempotent = true, Destructive = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Lists the security role catalog (SystemSecurityRoleEntity) with license type, sensitive-data flag, " +
                 "number of directly assigned users, and sub-role count. Filter by name/identifier text, license type, or assigned-only.")]
    public Task<RoleListResult> ListSecurityRoles(
        [Description("Optional partial match on role name, identifier, or description.")] string? search = null,
        [Description("Optional license type filter, e.g. Enterprise, Activity, Universal, None.")] string? licenseType = null,
        [Description("Only roles with at least one enabled user assignment. Default false.")] bool assignedOnly = false,
        [Description("Maximum roles to return (1-2000). Default 300.")] int top = 300,
        CancellationToken cancellationToken = default) =>
        ToolGuard.RunAsync(async () =>
        {
            var roles = await data.GetRolesAsync(cancellationToken);
            var assignments = await data.GetAssignmentsAsync(cancellationToken);
            var subRoles = await data.GetSubRolesAsync(cancellationToken);

            var userCounts = assignments
                .Where(a => !a.AssignmentStatus.Equals("Disabled", StringComparison.OrdinalIgnoreCase))
                .GroupBy(a => a.RoleIdentifier, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(g => g.Key, g => g.Select(a => a.UserId).Distinct(StringComparer.OrdinalIgnoreCase).Count(), StringComparer.OrdinalIgnoreCase);
            var subCounts = subRoles.GroupBy(s => s.ParentRoleIdentifier, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(g => g.Key, g => g.Count(), StringComparer.OrdinalIgnoreCase);

            var matches = roles
                .Where(r => string.IsNullOrWhiteSpace(search) ||
                            r.Name.Contains(search, StringComparison.OrdinalIgnoreCase) ||
                            r.Identifier.Contains(search, StringComparison.OrdinalIgnoreCase) ||
                            r.Description.Contains(search, StringComparison.OrdinalIgnoreCase))
                .Where(r => string.IsNullOrWhiteSpace(licenseType) || r.LicenseType.Equals(licenseType, StringComparison.OrdinalIgnoreCase))
                .Select(r => new RoleListItem(r.Identifier, r.Name, r.LicenseType, r.AccessToSensitiveData,
                    userCounts.GetValueOrDefault(r.Identifier), subCounts.GetValueOrDefault(r.Identifier), r.Description))
                .Where(r => !assignedOnly || r.DirectlyAssignedUsers > 0)
                .OrderByDescending(r => r.DirectlyAssignedUsers).ThenBy(r => r.Name, StringComparer.OrdinalIgnoreCase)
                .ToList();

            var page = matches.Take(ToolGuard.Clamp(top, 1, 2000)).ToList();
            return new RoleListResult(matches.Count, page.Count, page);
        });

    [McpServerTool(Name = "get_role_details", Title = "Role details",
        ReadOnly = true, Idempotent = true, Destructive = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Full picture of one role: metadata, parent roles, nested sub-roles, duties (direct and inherited through sub-roles), " +
                 "and user assignments. Accepts a role identifier (AOT name or GUID) or display name.")]
    public Task<RoleDetails> GetRoleDetails(
        [Description("Role identifier (e.g. LEDGERACCOUNTANT, -SYSADMIN-, or a GUID) or role name.")] string role,
        [Description("Include the duty list. Default true.")] bool includeDuties = true,
        CancellationToken cancellationToken = default) =>
        ToolGuard.RunAsync(async () =>
        {
            var r = await data.ResolveRoleAsync(role, cancellationToken);
            var roles = (await data.GetRolesAsync(cancellationToken)).ToDictionary(x => x.Identifier, StringComparer.OrdinalIgnoreCase);
            var expanded = await data.ExpandRolesAsync([r.Identifier], cancellationToken);
            var ancestors = await data.AncestorRolesAsync([r.Identifier], cancellationToken);
            ancestors.Remove(r.Identifier);

            var allDuties = await data.GetRoleDutiesAsync(cancellationToken);
            var direct = allDuties.Where(d => d.RoleIdentifier.Equals(r.Identifier, StringComparison.OrdinalIgnoreCase)).ToList();
            var effective = allDuties.Where(d => expanded.ContainsKey(d.RoleIdentifier))
                                     .DistinctBy(d => d.DutyIdentifier, StringComparer.OrdinalIgnoreCase).ToList();

            var assignments = (await data.GetAssignmentsAsync(cancellationToken))
                .Where(a => a.RoleIdentifier.Equals(r.Identifier, StringComparison.OrdinalIgnoreCase))
                .OrderBy(a => a.UserId).ToList();

            var subRoles = expanded.Where(kv => kv.Value != "direct")
                .Select(kv => new EffectiveRole(kv.Key, roles.TryGetValue(kv.Key, out var sr) ? sr.Name : kv.Key,
                    roles.TryGetValue(kv.Key, out var sr2) ? sr2.LicenseType : string.Empty, kv.Value))
                .ToList();

            var notes = new List<string>();
            bool sysAdmin = SecurityDataService.IsSystemAdministrator(r.Identifier);
            if (sysAdmin) notes.Add("System administrator grants unrestricted access and has no duty/privilege rows; it cannot be analysed at duty level.");
            if (Guid.TryParse(r.Identifier, out _)) notes.Add("GUID identifier: this role was created or copied in the Security configuration form (not deployed from code).");
            if (r.AccessToSensitiveData) notes.Add("Role is flagged AccessToSensitiveData.");
            if (direct.Count == 0 && subRoles.Count == 0 && !sysAdmin) notes.Add("Role has no duties or sub-roles in the duty entity; it may grant privileges directly. Use get_role_privileges.");

            return new RoleDetails(r, sysAdmin,
                ancestors.Select(a => roles.TryGetValue(a, out var ar) ? $"{ar.Name} [{a}]" : a).OrderBy(x => x).ToList(),
                subRoles, direct.Count, effective.Count,
                includeDuties
                    ? effective.Select(d => new DutyRef(d.DutyIdentifier, d.DutyName,
                                  d.RoleIdentifier.Equals(r.Identifier, StringComparison.OrdinalIgnoreCase) ? string.Empty : d.RoleIdentifier))
                               .OrderBy(d => d.DutyName).ToList()
                    : [],
                assignments.Count(a => !a.AssignmentStatus.Equals("Disabled", StringComparison.OrdinalIgnoreCase)),
                assignments, notes);
        });

    [McpServerTool(Name = "get_role_privileges", Title = "Role privileges",
        ReadOnly = true, Idempotent = true, Destructive = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Lists privileges granted by a role (SystemSecurityPrivilegeEntity), optionally including its nested sub-roles. " +
                 "Use search to narrow by privilege name/identifier text.")]
    public Task<PrivilegeListResult> GetRolePrivileges(
        [Description("Role identifier or name.")] string role,
        [Description("Optional partial text match on privilege identifier or name (filtered server-side).")] string? search = null,
        [Description("Also include privileges from nested sub-roles. Default true.")] bool includeSubRoles = true,
        [Description("Maximum privileges to return in the list (1-5000). Default 300; use search to narrow instead of raising this.")] int top = 300,
        [Description("Maximum rows to retrieve from D365 (1-50000). Default 20000.")] int maxRows = 20000,
        CancellationToken cancellationToken = default) =>
        ToolGuard.RunAsync(async () =>
        {
            var r = await data.ResolveRoleAsync(role, cancellationToken);
            IEnumerable<string> roleIds = includeSubRoles
                ? (await data.ExpandRolesAsync([r.Identifier], cancellationToken)).Keys
                : [r.Identifier];

            var (rows, truncated) = await data.GetPrivilegesAsync(roleIds, null, ToolGuard.Clamp(maxRows, 1, 50000), cancellationToken, search);
            var filtered = rows
                .GroupBy(p => p.PrivilegeIdentifier, StringComparer.OrdinalIgnoreCase)
                .Select(g => new PrivilegeRef(g.Key, g.First().PrivilegeName,
                    g.Any(p => p.RoleIdentifier.Equals(r.Identifier, StringComparison.OrdinalIgnoreCase))
                        ? string.Empty : string.Join(", ", g.Select(p => p.RoleIdentifier).Distinct(StringComparer.OrdinalIgnoreCase))))
                .OrderBy(p => p.PrivilegeIdentifier, StringComparer.OrdinalIgnoreCase)
                .ToList();

            if (SecurityDataService.IsSystemAdministrator(r.Identifier) && filtered.Count == 0)
                throw new McpException("System administrator has no privilege rows - it implicitly grants everything.");

            var page = filtered.Take(ToolGuard.Clamp(top, 1, 5000)).ToList();
            return new PrivilegeListResult(r.Identifier, r.Name, filtered.Count, page.Count, truncated, page);
        });

    [McpServerTool(Name = "get_role_permissions", Title = "Role object permissions",
        ReadOnly = true, Idempotent = true, Destructive = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Effective object-level permissions for a role (SystemSecurityPermissionEntity): each securable resource " +
                 "(tables, menu items, forms, services...) with Read/Update/Create/Delete/Correct/Invoke access, plus a summary by " +
                 "resource type and highest access. Each access type is Unset, Grant, or Deny (Deny overrides grants from any other role). " +
                 "Data entities are listed per channel: Data services (OData) and Data management (DMF). This entity is very large - always scope by role and, where possible, resourceType/resourceName.")]
    public Task<PermissionListResult> GetRolePermissions(
        [Description("Role identifier or name.")] string role,
        [Description("Optional resource type filter exactly as stored in D365 (e.g. Table, MenuItemDisplay, MenuItemAction, DataEntity). Check the summary of an unfiltered call to see available values.")] string? resourceType = null,
        [Description("Optional resource (AOT object) name; '*' wildcards supported, e.g. 'Vend*'.")] string? resourceName = null,
        [Description("Optional minimum access to include: Read, Update, Create, Correct, Delete, or Invoke.")] string? minimumAccess = null,
        [Description("Return individual permission rows (true) or only the summary (false). Default true.")] bool includeRows = true,
        [Description("Maximum permission rows to return in the list (1-5000). Default 200; the summary always covers everything retrieved.")] int top = 200,
        [Description("Maximum rows to retrieve from D365 (1-50000). Default 50000.")] int maxRows = 50000,
        CancellationToken cancellationToken = default) =>
        ToolGuard.RunAsync(async () =>
        {
            var r = await data.ResolveRoleAsync(role, cancellationToken);
            if (SecurityDataService.IsSystemAdministrator(r.Identifier))
                throw new McpException("System administrator implicitly has full access to every object; there are no permission rows to list.");

            var (rows, truncated) = await data.GetPermissionsAsync([r.Identifier], resourceName, resourceType,
                ToolGuard.Clamp(maxRows, 1, 50000), cancellationToken);
            // Keep Deny rows even when a minimum is requested - they matter for effective access.
            var filtered = rows.Where(p => AccessLevels.Meets(p, minimumAccess) || p.HasDeny).ToList();

            var summary = filtered.GroupBy(p => p.ResourceType, StringComparer.OrdinalIgnoreCase)
                .Select(g => new PermissionTypeSummary(g.Key,
                    g.Select(p => p.ResourceName).Distinct(StringComparer.OrdinalIgnoreCase).Count(),
                    g.GroupBy(p => p.HighestAccess).ToDictionary(x => x.Key, x => x.Count()),
                    g.Count(p => p.HasDeny)))
                .OrderByDescending(s => s.Resources).ToList();

            var rowsOut = includeRows
                ? filtered.OrderBy(p => p.ResourceType).ThenBy(p => p.ResourceName).Take(ToolGuard.Clamp(top, 1, 5000)).Select(PermissionRef.From).ToList()
                : [];
            return new PermissionListResult(r.Identifier, r.Name, filtered.Count, rowsOut.Count, truncated, summary, rowsOut);
        });

    [McpServerTool(Name = "compare_roles", Title = "Compare two roles",
        ReadOnly = true, Idempotent = true, Destructive = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Compares two roles (including their nested sub-roles) at duty or privilege level: shared items, items unique " +
                 "to each, and a Jaccard similarity score. Useful for role consolidation and for checking a copied/custom role against its source.")]
    public Task<RoleComparison> CompareRoles(
        [Description("First role identifier or name.")] string roleA,
        [Description("Second role identifier or name.")] string roleB,
        [Description("'duty' (default, cheap) or 'privilege' (more granular, larger queries).")] string level = "duty",
        [Description("Maximum privilege rows per role when level=privilege. Default 20000.")] int maxRows = 20000,
        CancellationToken cancellationToken = default) =>
        ToolGuard.RunAsync(() => analysis.CompareRolesAsync(roleA, roleB, level, ToolGuard.Clamp(maxRows, 1, 50000), cancellationToken));
}
