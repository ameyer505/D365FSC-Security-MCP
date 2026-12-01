using System.ComponentModel;
using ModelContextProtocol;

namespace D365McpServer.Security;

// ---------------------------------------------------------------------- result shapes

public sealed record SodViolation(
    string RuleName,
    string Severity,
    string Risk,
    string Mitigation,
    string UserId,
    string FirstDutyIdentifier,
    string FirstDutyName,
    [property: Description("Effective roles that grant the first duty.")]
    IReadOnlyList<string> FirstDutyGrantedBy,
    string SecondDutyIdentifier,
    string SecondDutyName,
    IReadOnlyList<string> SecondDutyGrantedBy,
    [property: Description("True when a matching record exists in the SoD conflicts log (i.e. it was raised and overridden/resolved in D365).")]
    bool LoggedInConflictLog,
    string Resolution,
    string ReasonForOverride);

public sealed record UserAccessProfile(
    UserInfo User,
    [property: Description("Enabled roles: direct assignments plus sub-roles inherited through them.")]
    IReadOnlyList<EffectiveRole> EffectiveRoles,
    [property: Description("Assignments that exist but are Disabled (excluded from effective access).")]
    IReadOnlyList<RoleAssignment> DisabledAssignments,
    [property: Description("Direct assignments created by automatic role assignment rules rather than manually.")]
    IReadOnlyList<string> AutomaticallyAssignedRoles,
    [property: Description("Highest license type declared across the user's effective roles (role-declared, not the entitlement report).")]
    string HighestRoleLicense,
    IReadOnlyList<string> LicenseDrivingRoles,
    bool IsSystemAdministrator,
    int EffectiveDutyCount,
    [property: Description("Effective duties; empty unless includeDuties=true.")]
    IReadOnlyList<DutyRef> Duties,
    IReadOnlyList<SodViolation> SodViolations,
    IReadOnlyList<SodConflict> LoggedSodConflicts,
    IReadOnlyList<string> Notes);

public sealed record SodEvaluation(
    int UsersEvaluated,
    int ActiveRulesEvaluated,
    int ViolationCount,
    int UnloggedViolationCount,
    IReadOnlyList<string> SystemAdministratorUsers,
    IReadOnlyList<SodViolation> Violations,
    IReadOnlyList<string> Notes);

public sealed record GrantingRole(string RoleIdentifier, string RoleName, string LicenseType, string Via, string Access);

public sealed record AccessHolder(
    string UserId,
    string UserName,
    bool Enabled,
    IReadOnlyList<string> ViaRoles,
    [property: Description("For resources: the user's net access per resource/channel after Deny overrides are applied.")]
    string EffectiveAccess = "");

public sealed record BlockedHolder(
    string UserId,
    string UserName,
    bool Enabled,
    [property: Description("Roles that would grant the access.")]
    IReadOnlyList<string> GrantingRoles,
    [property: Description("Roles whose Deny overrides those grants.")]
    IReadOnlyList<string> DenyingRoles);

public sealed record AccessHolders(
    string Kind,
    string Identifier,
    int GrantingRoleCount,
    int UserCount,
    [property: Description("Users who only have this access through System administrator. Listed in Users only when includeSystemAdministrators=true.")]
    int SystemAdministratorOnlyUserCount,
    IReadOnlyList<GrantingRole> GrantingRoles,
    IReadOnlyList<AccessHolder> Users,
    [property: Description("For resources: roles with an explicit Deny on the resource (Deny overrides any Grant the user gets elsewhere).")]
    IReadOnlyList<GrantingRole> DenyingRoles,
    [property: Description("Users who hold a granting role but are blocked by a Deny from another role they hold.")]
    IReadOnlyList<BlockedHolder> BlockedByDeny,
    bool Truncated,
    IReadOnlyList<string> Notes);

public sealed record RoleComparison(
    RoleInfo RoleA,
    RoleInfo RoleB,
    string Level,
    int CountA,
    int CountB,
    int SharedCount,
    [property: Description("Jaccard similarity of the two sets (0-1). High values suggest consolidation candidates.")]
    double Similarity,
    IReadOnlyList<string> OnlyInA,
    IReadOnlyList<string> OnlyInB,
    IReadOnlyList<string> Shared,
    bool Truncated);

public sealed record LicenseUser(string UserId, string UserName, string HighestRoleLicense, IReadOnlyList<string> DrivingRoles);

public sealed record LicenseTierCount(string LicenseType, int Users);

public sealed record RoleLicenseImpact(string RoleIdentifier, string RoleName, string LicenseType, int UsersWhereThisRoleDrivesLicense);

public sealed record LicenseSummary(
    int UsersAnalyzed,
    IReadOnlyList<LicenseTierCount> UsersByHighestRoleLicense,
    [property: Description("Roles that are the reason users land on Enterprise/Activity tiers - the first places to look for license savings.")]
    IReadOnlyList<RoleLicenseImpact> TopLicenseDrivingRoles,
    [property: Description("Per-user detail; empty unless includeUsers=true.")]
    IReadOnlyList<LicenseUser> Users,
    IReadOnlyList<string> Notes);

// ---------------------------------------------------------------------- service

/// <summary>Composite analysis (access profiles, SoD evaluation, who-has-access, role comparison, license tiers).</summary>
public sealed class SecurityAnalysisService
{
    private readonly SecurityDataService _data;

    public SecurityAnalysisService(SecurityDataService data) => _data = data;

    public async Task<UserAccessProfile> GetUserAccessProfileAsync(string userInput, bool includeDuties, CancellationToken ct)
    {
        var user = await _data.ResolveUserAsync(userInput, ct);
        var assignments = (await _data.GetAssignmentsAsync(ct))
            .Where(a => a.UserId.Equals(user.UserId, StringComparison.OrdinalIgnoreCase))
            .OrderBy(a => a.RoleName).ToList();
        var effective = await _data.GetEffectiveRolesAsync(user.UserId, includeDisabled: false, ct);

        var dutyIndex = await DutyIndexAsync(ct);
        var duties = effective
            .SelectMany(r => dutyIndex.TryGetValue(r.RoleIdentifier, out var d) ? d : [])
            .DistinctBy(d => (d.RoleIdentifier, d.DutyIdentifier), TupleComparer)
            .ToList();

        var (license, driving) = HighestLicense(effective);
        bool isSysAdmin = effective.Any(r => SecurityDataService.IsSystemAdministrator(r.RoleIdentifier));

        var evaluation = await EvaluateSodCoreAsync([user], ct);
        var logged = (await _data.GetSodConflictsAsync(ct))
            .Where(c => c.UserId.Equals(user.UserId, StringComparison.OrdinalIgnoreCase)).ToList();

        var notes = new List<string>();
        if (!user.Enabled) notes.Add("User is disabled in D365; assignments remain but cannot be used until re-enabled.");
        if (isSysAdmin) notes.Add("User holds System administrator (-SYSADMIN-), which bypasses role/duty/privilege security entirely. Duty-level analysis understates their access.");
        var disabled = assignments.Count(a => a.AssignmentStatus.Equals("Disabled", StringComparison.OrdinalIgnoreCase));
        if (disabled > 0) notes.Add($"{disabled} role assignment(s) are Disabled and excluded from effective access.");
        if (user.ExternalUser) notes.Add("User is flagged as external.");
        if (effective.Count == 0) notes.Add("User has no enabled role assignments.");

        return new UserAccessProfile(
            user, effective,
            assignments.Where(a => a.AssignmentStatus.Equals("Disabled", StringComparison.OrdinalIgnoreCase)).ToList(),
            assignments.Where(a => a.AssignmentMode.Equals("Automatic", StringComparison.OrdinalIgnoreCase)).Select(a => a.RoleIdentifier).ToList(),
            license, driving, isSysAdmin,
            duties.Select(d => d.DutyIdentifier).Distinct(StringComparer.OrdinalIgnoreCase).Count(),
            includeDuties
                ? duties.GroupBy(d => d.DutyIdentifier, StringComparer.OrdinalIgnoreCase)
                        .Select(g => new DutyRef(g.Key, g.First().DutyName, string.Join(", ", g.Select(d => d.RoleName).Distinct())))
                        .OrderBy(d => d.DutyName).ToList()
                : [],
            evaluation.Violations, logged, notes);
    }

    public async Task<SodEvaluation> EvaluateSodAsync(string? userInput, bool enabledUsersOnly, string? minimumSeverity, CancellationToken ct)
    {
        IReadOnlyList<UserInfo> users = userInput is { Length: > 0 }
            ? [await _data.ResolveUserAsync(userInput, ct)]
            : (await _data.GetUsersAsync(ct)).Where(u => !enabledUsersOnly || u.Enabled).ToList();

        var result = await EvaluateSodCoreAsync(users, ct);
        if (string.IsNullOrWhiteSpace(minimumSeverity)) return result;

        int min = SeverityRank(minimumSeverity);
        var filtered = result.Violations.Where(v => SeverityRank(v.Severity) >= min).ToList();
        return result with
        {
            Violations = filtered,
            ViolationCount = filtered.Count,
            UnloggedViolationCount = filtered.Count(v => !v.LoggedInConflictLog)
        };
    }

    public async Task<AccessHolders> FindAccessAsync(string kind, string identifier, string? minimumAccess, bool includeSystemAdministrators, int maxRows, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(identifier)) throw new McpException("identifier is required.");
        kind = (kind ?? string.Empty).Trim().ToLowerInvariant();
        var roles = (await _data.GetRolesAsync(ct)).ToDictionary(r => r.Identifier, StringComparer.OrdinalIgnoreCase);
        var notes = new List<string>();
        bool truncated = false;

        // role id -> access description (null when not applicable)
        var directGrants = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        var directDenies = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        List<RolePermission>? resourcePerms = null;
        string resolvedId = identifier.Trim();

        switch (kind)
        {
            case "role":
                var role = await _data.ResolveRoleAsync(identifier, ct);
                resolvedId = role.Identifier;
                directGrants[role.Identifier] = null;
                break;

            case "duty":
                var roleDuties = await _data.GetRoleDutiesAsync(ct);
                var dutyMatches = roleDuties.Where(d => d.DutyIdentifier.Equals(resolvedId, StringComparison.OrdinalIgnoreCase)).ToList();
                if (dutyMatches.Count == 0)
                    dutyMatches = roleDuties.Where(d => d.DutyName.Equals(resolvedId, StringComparison.OrdinalIgnoreCase)).ToList();
                if (dutyMatches.Count == 0)
                    throw new McpException($"No role contains duty '{identifier}'. Duty identifiers are AOT names such as VendVendorMasterMaintain.");
                resolvedId = dutyMatches[0].DutyIdentifier;
                foreach (var d in dutyMatches) directGrants[d.RoleIdentifier] = null;
                break;

            case "privilege":
                var (privs, privTrunc) = await _data.GetPrivilegesAsync(null, resolvedId, maxRows, ct);
                truncated |= privTrunc;
                if (privs.Count == 0)
                    throw new McpException($"No role grants privilege '{identifier}'. Privilege identifiers are AOT names such as VendTableMaintain (exact match, case-insensitive in most environments).");
                foreach (var p in privs) directGrants[p.RoleIdentifier] = null;
                break;

            case "resource":
            case "object":
            case "menuitem":
            case "table":
                var (perms, permTrunc) = await _data.GetPermissionsAsync(null, resolvedId, null, maxRows, ct);
                truncated |= permTrunc;
                resourcePerms = perms.ToList();
                var granted = perms.Where(p => AccessLevels.Meets(p, minimumAccess)).ToList();
                if (granted.Count == 0)
                    throw new McpException($"No role grants {(minimumAccess ?? "any")} access to resource '{identifier}'. Use the AOT object name (e.g. VendTable, VendTableListPage); '*' wildcards are allowed.");
                foreach (var g in granted.GroupBy(p => p.RoleIdentifier, StringComparer.OrdinalIgnoreCase))
                    directGrants[g.Key] = string.Join("; ", g.Select(Describe).Distinct().Take(6));
                foreach (var g in perms.Where(p => p.HasDeny).GroupBy(p => p.RoleIdentifier, StringComparer.OrdinalIgnoreCase))
                    directDenies[g.Key] = string.Join("; ", g.Select(p =>
                        $"{Label(p)}: Deny {string.Join("/", AccessLevels.Ordered.Where(AccessLevels.DeniedTypes(p).Contains))}").Distinct().Take(6));
                if (perms.Any(p => p.Channel.Length > 0))
                    notes.Add("Data entities carry separate permissions per channel: Data services (OData) and Data management (DMF). Access is shown per channel.");
                if (granted.Select(p => p.BaseResourceName).Distinct(StringComparer.OrdinalIgnoreCase).Count() > 1)
                    notes.Add("The name matched multiple resources; access is listed per role.");
                break;

            default:
                throw new McpException("kind must be one of: role, duty, privilege, resource.");
        }

        // Roles that include a granting role as a sub-role also grant the access.
        var allGranting = await _data.AncestorRolesAsync(directGrants.Keys, ct);
        var grantingRoles = allGranting.Select(id =>
        {
            roles.TryGetValue(id, out var r);
            bool direct = directGrants.TryGetValue(id, out var access);
            return new GrantingRole(id, r?.Name ?? id, r?.LicenseType ?? string.Empty,
                direct ? (kind == "role" ? "is the role" : "grants directly") : "contains a granting role as a sub-role",
                direct ? access ?? string.Empty : string.Empty);
        }).OrderBy(g => g.Via).ThenBy(g => g.RoleName).ToList();

        // System administrator implicitly has everything.
        allGranting.Add("-SYSADMIN-");

        var users = (await _data.GetUsersAsync(ct)).ToDictionary(u => u.UserId, StringComparer.OrdinalIgnoreCase);
        var holders = (await _data.GetAssignmentsAsync(ct))
            .Where(a => !a.AssignmentStatus.Equals("Disabled", StringComparison.OrdinalIgnoreCase) && allGranting.Contains(a.RoleIdentifier))
            .GroupBy(a => a.UserId, StringComparer.OrdinalIgnoreCase)
            .Select(g =>
            {
                users.TryGetValue(g.Key, out var u);
                return new AccessHolder(g.Key, u?.UserName ?? g.Key, u?.Enabled ?? false,
                    g.Select(a => a.RoleName.Length > 0 ? a.RoleName : a.RoleIdentifier).Distinct().OrderBy(x => x).ToList());
            })
            .OrderByDescending(h => h.Enabled).ThenBy(h => h.UserName)
            .ToList();

        // Deny overrides Grant: re-evaluate each holder's net access across all of their roles.
        var blocked = new List<BlockedHolder>();
        var denyingRoles = new List<GrantingRole>();
        if (resourcePerms is not null)
        {
            var rowsByRole = resourcePerms.ToLookup(p => p.RoleIdentifier, StringComparer.OrdinalIgnoreCase);
            var evaluated = new List<AccessHolder>();
            foreach (var h in holders)
            {
                var effective = await _data.GetEffectiveRolesAsync(h.UserId, includeDisabled: false, ct);
                if (effective.Any(r => SecurityDataService.IsSystemAdministrator(r.RoleIdentifier))) { evaluated.Add(h); continue; }

                var rows = effective.SelectMany(r => rowsByRole[r.RoleIdentifier]).ToList();
                var perResource = rows.GroupBy(p => p.ResourceName, StringComparer.OrdinalIgnoreCase).Select(g =>
                {
                    var grant = g.SelectMany(AccessLevels.GrantedTypes).ToHashSet(StringComparer.OrdinalIgnoreCase);
                    var deny = g.SelectMany(AccessLevels.DeniedTypes).ToHashSet(StringComparer.OrdinalIgnoreCase);
                    grant.ExceptWith(deny);
                    return (Row: g.First(), Net: grant, Denied: deny.Count > 0);
                }).ToList();

                var meeting = perResource.Where(x => AccessLevels.Meets(x.Net, minimumAccess)).ToList();
                if (meeting.Count > 0)
                {
                    evaluated.Add(h with
                    {
                        EffectiveAccess = string.Join("; ", meeting.Select(x =>
                            $"{Label(x.Row)}: {string.Join("/", AccessLevels.Ordered.Where(x.Net.Contains))}"))
                    });
                }
                else
                {
                    var userRoleIds = effective.Select(r => r.RoleIdentifier).ToHashSet(StringComparer.OrdinalIgnoreCase);
                    blocked.Add(new BlockedHolder(h.UserId, h.UserName, h.Enabled, h.ViaRoles,
                        directDenies.Keys.Where(userRoleIds.Contains)
                            .Select(id => roles.TryGetValue(id, out var r) ? r.Name : id).Distinct().OrderBy(x => x).ToList()));
                }
            }
            holders = evaluated;

            denyingRoles = directDenies.Select(kv =>
            {
                roles.TryGetValue(kv.Key, out var r);
                return new GrantingRole(kv.Key, r?.Name ?? kv.Key, r?.LicenseType ?? string.Empty, "explicit Deny", kv.Value ?? string.Empty);
            }).OrderBy(d => d.RoleName).ToList();

            if (blocked.Count > 0)
                notes.Add($"{blocked.Count} user(s) hold a granting role but an explicit Deny from another role overrides it; see blockedByDeny.");
        }

        static bool SysAdminOnly(AccessHolder h) => h.ViaRoles.All(r => r.Equals("System administrator", StringComparison.OrdinalIgnoreCase) || r.Equals("-SYSADMIN-", StringComparison.OrdinalIgnoreCase));
        int sysAdminOnly = holders.Count(SysAdminOnly);
        if (!includeSystemAdministrators) holders = holders.Where(h => !SysAdminOnly(h)).ToList();
        notes.Add(includeSystemAdministrators
            ? "System administrators are included: that role implicitly grants all access."
            : $"{sysAdminOnly} user(s) also have this access only through System administrator; pass includeSystemAdministrators=true to list them.");

        return new AccessHolders(kind, resolvedId, grantingRoles.Count, holders.Count, sysAdminOnly, grantingRoles, holders,
            denyingRoles, blocked, truncated, notes);

        static string Label(RolePermission p) =>
            p.Channel.Length == 0 ? $"{p.BaseResourceName} ({p.ResourceType})" : $"{p.BaseResourceName} [{p.Channel}]";

        static string Describe(RolePermission p) =>
            $"{Label(p)}: {string.Join("/", AccessLevels.Ordered.Where(AccessLevels.GrantedTypes(p).Contains))}";
    }

    public async Task<RoleComparison> CompareRolesAsync(string roleA, string roleB, string level, int maxRows, CancellationToken ct)
    {
        var a = await _data.ResolveRoleAsync(roleA, ct);
        var b = await _data.ResolveRoleAsync(roleB, ct);
        bool truncated = false;
        HashSet<string> setA, setB;
        var expandedA = (await _data.ExpandRolesAsync([a.Identifier], ct)).Keys;
        var expandedB = (await _data.ExpandRolesAsync([b.Identifier], ct)).Keys;

        switch (level.Trim().ToLowerInvariant())
        {
            case "duty":
                var idx = await DutyIndexAsync(ct);
                setA = Collect(expandedA, idx, d => $"{d.DutyIdentifier} ({d.DutyName})");
                setB = Collect(expandedB, idx, d => $"{d.DutyIdentifier} ({d.DutyName})");
                break;
            case "privilege":
                var (pa, ta) = await _data.GetPrivilegesAsync(expandedA, null, maxRows, ct);
                var (pb, tb) = await _data.GetPrivilegesAsync(expandedB, null, maxRows, ct);
                truncated = ta || tb;
                setA = pa.Select(p => $"{p.PrivilegeIdentifier} ({p.PrivilegeName})").ToHashSet(StringComparer.OrdinalIgnoreCase);
                setB = pb.Select(p => $"{p.PrivilegeIdentifier} ({p.PrivilegeName})").ToHashSet(StringComparer.OrdinalIgnoreCase);
                break;
            default:
                throw new McpException("level must be 'duty' or 'privilege'.");
        }

        var shared = setA.Intersect(setB, StringComparer.OrdinalIgnoreCase).OrderBy(x => x).ToList();
        var onlyA = setA.Except(setB, StringComparer.OrdinalIgnoreCase).OrderBy(x => x).ToList();
        var onlyB = setB.Except(setA, StringComparer.OrdinalIgnoreCase).OrderBy(x => x).ToList();
        int union = setA.Union(setB, StringComparer.OrdinalIgnoreCase).Count();
        const int listCap = 150;

        return new RoleComparison(a, b, level, setA.Count, setB.Count, shared.Count,
            union == 0 ? 0 : Math.Round((double)shared.Count / union, 3),
            onlyA.Take(listCap).ToList(), onlyB.Take(listCap).ToList(), shared.Take(listCap).ToList(),
            truncated || onlyA.Count > listCap || onlyB.Count > listCap || shared.Count > listCap);

        static HashSet<string> Collect(IEnumerable<string> roleIds, Dictionary<string, List<RoleDuty>> idx, Func<RoleDuty, string> key) =>
            roleIds.SelectMany(r => idx.TryGetValue(r, out var d) ? d : []).Select(key).ToHashSet(StringComparer.OrdinalIgnoreCase);
    }

    public async Task<LicenseSummary> GetLicenseSummaryAsync(bool enabledUsersOnly, bool includeUsers, CancellationToken ct)
    {
        var users = (await _data.GetUsersAsync(ct)).Where(u => !enabledUsersOnly || u.Enabled).ToList();
        var perUser = new List<LicenseUser>();
        var drivingCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var roles = (await _data.GetRolesAsync(ct)).ToDictionary(r => r.Identifier, StringComparer.OrdinalIgnoreCase);

        foreach (var u in users)
        {
            var effective = await _data.GetEffectiveRolesAsync(u.UserId, includeDisabled: false, ct);
            var (license, driving) = HighestLicense(effective);
            perUser.Add(new LicenseUser(u.UserId, u.UserName, license, driving));
            if (LicenseTiers.Rank(license) >= 3)
                foreach (var d in driving) drivingCounts[d] = drivingCounts.GetValueOrDefault(d) + 1;
        }

        var tiers = perUser.GroupBy(p => p.HighestRoleLicense, StringComparer.OrdinalIgnoreCase)
            .Select(g => new LicenseTierCount(g.Key, g.Count()))
            .OrderByDescending(t => LicenseTiers.Rank(t.LicenseType)).ThenByDescending(t => t.Users).ToList();

        var topRoles = drivingCounts
            .Select(kv => roles.TryGetValue(kv.Key, out var r)
                ? new RoleLicenseImpact(r.Identifier, r.Name, r.LicenseType, kv.Value)
                : new RoleLicenseImpact(kv.Key, kv.Key, string.Empty, kv.Value))
            .OrderByDescending(r => r.UsersWhereThisRoleDrivesLicense).Take(25).ToList();

        return new LicenseSummary(users.Count, tiers, topRoles,
            includeUsers ? perUser.OrderByDescending(p => LicenseTiers.Rank(p.HighestRoleLicense)).ThenBy(p => p.UserName).ToList() : [],
            [
                "License types come from each role's declared UserLicenseType (SystemSecurityRoleEntity). This is a role-design view, " +
                "not a substitute for the 'User security governance' / license reports, which evaluate entry-point level entitlements per app.",
                "A role is 'driving' when it is at the user's highest tier; removing it alone may not lower the tier if other roles share that tier."
            ]);
    }

    // ---------------------------------------------------------------------- SoD core

    private async Task<SodEvaluation> EvaluateSodCoreAsync(IReadOnlyList<UserInfo> users, CancellationToken ct)
    {
        var (allRules, limitation) = await _data.GetSodRulesWithFallbackAsync(ct);
        var rules = allRules.Where(r => r.IsActive).ToList();
        var conflicts = await _data.GetSodConflictsAsync(ct);
        var dutyIndex = await DutyIndexAsync(ct);
        var violations = new List<SodViolation>();
        var sysAdmins = new List<string>();

        foreach (var user in users)
        {
            var effective = await _data.GetEffectiveRolesAsync(user.UserId, includeDisabled: false, ct);
            if (effective.Any(r => SecurityDataService.IsSystemAdministrator(r.RoleIdentifier))) sysAdmins.Add(user.UserId);

            // duty -> roles that grant it, for this user
            var dutyRoles = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            foreach (var role in effective)
            {
                if (!dutyIndex.TryGetValue(role.RoleIdentifier, out var duties)) continue;
                foreach (var d in duties)
                {
                    if (!dutyRoles.TryGetValue(d.DutyIdentifier, out var list)) dutyRoles[d.DutyIdentifier] = list = [];
                    if (!list.Contains(role.RoleName)) list.Add(role.RoleName);
                }
            }

            foreach (var rule in rules)
            {
                if (!dutyRoles.TryGetValue(rule.FirstDutyIdentifier, out var firstRoles) ||
                    !dutyRoles.TryGetValue(rule.SecondDutyIdentifier, out var secondRoles)) continue;

                var log = conflicts.FirstOrDefault(c =>
                    c.UserId.Equals(user.UserId, StringComparison.OrdinalIgnoreCase) &&
                    c.RuleName.Equals(rule.Name, StringComparison.OrdinalIgnoreCase));

                violations.Add(new SodViolation(rule.Name, rule.Severity, rule.Risk, rule.Mitigation, user.UserId,
                    rule.FirstDutyIdentifier, rule.FirstDutyName, firstRoles,
                    rule.SecondDutyIdentifier, rule.SecondDutyName, secondRoles,
                    log is not null, log?.Resolution ?? string.Empty, log?.ReasonForOverride ?? string.Empty));
            }
        }

        var notes = new List<string>
        {
            "Evaluated against this environment's own SoD rules (SystemSegregationOfDutiesRuleEntity) at the duty level, including duties inherited through sub-roles."
        };
        if (limitation is not null) notes.Add(limitation);
        if (rules.Count == 0) notes.Add("No active SoD rules were available, so nothing could be evaluated.");
        if (sysAdmins.Count > 0) notes.Add("System administrators bypass duty-based security; treat them as conflicting with every rule.");

        return new SodEvaluation(users.Count, rules.Count, violations.Count, violations.Count(v => !v.LoggedInConflictLog),
            sysAdmins, violations.OrderByDescending(v => SeverityRank(v.Severity)).ThenBy(v => v.UserId).ToList(), notes);
    }

    // ---------------------------------------------------------------------- helpers

    private async Task<Dictionary<string, List<RoleDuty>>> DutyIndexAsync(CancellationToken ct) =>
        (await _data.GetRoleDutiesAsync(ct))
            .GroupBy(d => d.RoleIdentifier, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase);

    private static (string License, IReadOnlyList<string> Driving) HighestLicense(IReadOnlyList<EffectiveRole> effective)
    {
        if (effective.Count == 0) return ("None", []);
        var license = LicenseTiers.Highest(effective.Select(e => e.LicenseType));
        int rank = LicenseTiers.Rank(license);
        var driving = rank == 0
            ? []
            : effective.Where(e => LicenseTiers.Rank(e.LicenseType) == rank).Select(e => e.RoleIdentifier).Distinct().ToList();
        return (license, driving);
    }

    private static int SeverityRank(string? severity) => severity?.Trim().ToLowerInvariant() switch
    {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0
    };

    private static readonly IEqualityComparer<(string, string)> TupleComparer = new CaseInsensitiveTupleComparer();

    private sealed class CaseInsensitiveTupleComparer : IEqualityComparer<(string, string)>
    {
        public bool Equals((string, string) x, (string, string) y) =>
            StringComparer.OrdinalIgnoreCase.Equals(x.Item1, y.Item1) && StringComparer.OrdinalIgnoreCase.Equals(x.Item2, y.Item2);

        public int GetHashCode((string, string) obj) =>
            HashCode.Combine(StringComparer.OrdinalIgnoreCase.GetHashCode(obj.Item1), StringComparer.OrdinalIgnoreCase.GetHashCode(obj.Item2));
    }
}
