using System.Collections.Concurrent;
using D365McpServer.Configuration;
using D365McpServer.OData;
using Microsoft.Extensions.Logging;
using ModelContextProtocol;

namespace D365McpServer.Security;

public sealed record CacheEntryStatus(string Dataset, DateTimeOffset LoadedAtUtc, int Rows, bool Truncated);

/// <summary>
/// Typed access to the native F&amp;SC security entities. Small, slow-changing sets (users, roles, assignments,
/// sub-roles, role duties, SoD) are loaded once and cached; the large sets (privileges, permissions) are always
/// queried server-side with a filter.
/// </summary>
public sealed class SecurityDataService
{
    private const string SysAdminIdentifier = "-SYSADMIN-";
    private const int FilterChunkSize = 15;

    private readonly ODataClient _odata;
    private readonly EntitySetResolver _resolver;
    private readonly ILogger<SecurityDataService> _logger;
    private readonly TimeSpan _ttl;
    private readonly ConcurrentDictionary<string, CacheEntry> _cache = new(StringComparer.OrdinalIgnoreCase);

    public SecurityDataService(ODataClient odata, EntitySetResolver resolver, D365Options options, ILogger<SecurityDataService> logger)
    {
        _odata = odata;
        _resolver = resolver;
        _logger = logger;
        _ttl = TimeSpan.FromMinutes(Math.Max(0, options.CacheMinutes));
    }

    public static bool IsSystemAdministrator(string roleIdentifier) =>
        roleIdentifier.Equals(SysAdminIdentifier, StringComparison.OrdinalIgnoreCase);

    // ------------------------------------------------------------------ cached datasets

    public Task<IReadOnlyList<UserInfo>> GetUsersAsync(CancellationToken ct) =>
        CachedAsync(SecurityEntities.Users, row => new UserInfo(
            UserId: row.Str("UserId"),
            UserName: row.Str("UserName", "PersonName"),
            Email: row.Str("Email"),
            Alias: row.Str("Alias"),
            Enabled: row.Bool("Enabled"),
            Company: row.Str("Company"),
            AccountType: row.Str("AccountType"),
            NetworkDomain: row.Str("NetworkDomain"),
            ExternalUser: row.Bool("ExternalUser")), ct);

    public Task<IReadOnlyList<RoleInfo>> GetRolesAsync(CancellationToken ct) =>
        CachedAsync(SecurityEntities.Roles, row => new RoleInfo(
            Identifier: row.Str("SecurityRoleIdentifier"),
            Name: row.Str("SecurityRoleName"),
            Description: row.Str("Description"),
            LicenseType: row.Str("UserLicenseType"),
            AccessToSensitiveData: row.Bool("AccessToSensitiveData"),
            ContextString: row.Str("ContextString")), ct);

    public Task<IReadOnlyList<RoleAssignment>> GetAssignmentsAsync(CancellationToken ct) =>
        CachedAsync(SecurityEntities.UserRoleAssociations, row => new RoleAssignment(
            UserId: row.Str("UserId"),
            RoleIdentifier: row.Str("SecurityRoleIdentifier"),
            RoleName: row.Str("SecurityRoleName"),
            AssignmentMode: row.Str("AssignmentMode"),
            AssignmentStatus: row.Str("AssignmentStatus")), ct);

    public Task<IReadOnlyList<SubRoleLink>> GetSubRolesAsync(CancellationToken ct) =>
        CachedAsync(SecurityEntities.SubRoles, row => new SubRoleLink(
            ParentRoleIdentifier: row.Str("SecurityRoleIdentifier"),
            ParentRoleName: row.Str("SecurityRoleName"),
            SubRoleIdentifier: row.Str("SecuritySubRoleIdentifier"),
            SubRoleName: row.Str("SecuritySubRoleName")), ct);

    public Task<IReadOnlyList<RoleDuty>> GetRoleDutiesAsync(CancellationToken ct) =>
        CachedAsync(SecurityEntities.RoleDuties, row => new RoleDuty(
            RoleIdentifier: row.Str("SecurityRoleIdentifier"),
            RoleName: row.Str("SecurityRoleName"),
            DutyIdentifier: row.Str("SecurityDutyIdentifier"),
            DutyName: row.Str("SecurityDutyName")), ct);

    public Task<IReadOnlyList<SodRule>> GetSodRulesAsync(CancellationToken ct) =>
        CachedAsync(SecurityEntities.SodRules, row =>
        {
            var from = row.Date("ValidFrom");
            var to = row.Date("ValidTo");
            var now = DateTimeOffset.UtcNow;
            return new SodRule(
                Name: row.Str("Name"),
                FirstDutyIdentifier: row.Str("FirstSecurityDutyIdentifier"),
                FirstDutyName: row.Str("FirstSecurityDutyName"),
                SecondDutyIdentifier: row.Str("SecondSecurityDutyIdentifier"),
                SecondDutyName: row.Str("SecondSecurityDutyName"),
                Severity: row.Str("Severity"),
                Risk: row.Str("Risk"),
                Mitigation: row.Str("Mitigation"),
                ValidFrom: from?.ToString("O") ?? string.Empty,
                ValidTo: to?.ToString("O") ?? string.Empty,
                IsActive: (from is null || from <= now) && (to is null || to >= now));
        }, ct);

    /// <summary>
    /// SoD rules with provenance. SystemSegregationOfDutiesRuleEntity is DMF-only (not OData-public) in many environments;
    /// in that case rules are reconstructed from the conflict log, which carries the rule name and both duties
    /// but not severity/risk/mitigation, and only covers rules that have fired at least once.
    /// </summary>
    public async Task<(IReadOnlyList<SodRule> Rules, string? Limitation)> GetSodRulesWithFallbackAsync(CancellationToken ct)
    {
        try
        {
            return (await GetSodRulesAsync(ct).ConfigureAwait(false), null);
        }
        catch (McpException ex) when (ex.Message.StartsWith("Could not find an OData entity set", StringComparison.Ordinal))
        {
            var conflicts = await GetSodConflictsAsync(ct).ConfigureAwait(false);
            var derived = conflicts
                .Where(c => c.RuleName.Length > 0 && c.ExistingDutyIdentifier.Length > 0 && c.NewDutyIdentifier.Length > 0)
                .GroupBy(c => c.RuleName, StringComparer.OrdinalIgnoreCase)
                .Select(g =>
                {
                    var c = g.First();
                    return new SodRule(c.RuleName, c.ExistingDutyIdentifier, c.ExistingDutyName, c.NewDutyIdentifier, c.NewDutyName,
                        Severity: string.Empty, Risk: string.Empty, Mitigation: string.Empty, ValidFrom: string.Empty, ValidTo: string.Empty, IsActive: true);
                })
                .ToList();
            return (derived,
                "SystemSegregationOfDutiesRuleEntity is not published to OData in this environment, so SoD rules were reconstructed " +
                $"from the conflict log ({derived.Count} rule(s)). Rules that have never produced a logged conflict are not included, " +
                "and severity/risk/mitigation are unavailable. To get full rules, make the rule entity OData-public via an extension.");
        }
    }

    public Task<IReadOnlyList<SodConflict>> GetSodConflictsAsync(CancellationToken ct) =>
        CachedAsync(SecurityEntities.SodConflicts, row => new SodConflict(
            RuleName: row.Str("SegregationOfDutiesRuleName", "RuleName", "Name"),
            UserId: row.Str("User", "UserId"),
            ExistingRoleIdentifier: row.Str("ExistingRoleIdentifier"),
            ExistingRoleName: row.Str("ExistingRoleName"),
            ExistingDutyIdentifier: row.Str("ExistingDutyIdentifier"),
            ExistingDutyName: row.Str("ExistingDutyName"),
            NewRoleIdentifier: row.Str("NewRoleIdentifier"),
            NewRoleName: row.Str("NewRoleName"),
            NewDutyIdentifier: row.Str("NewDutyIdentifier"),
            NewDutyName: row.Str("NewDutyName"),
            AssignmentMode: row.Str("AssignmentMode"),
            ReasonForOverride: row.Str("ReasonForOverride"),
            Resolution: row.Str("Resolution")), ct);

    // ------------------------------------------------------------------ filtered (large) datasets

    public async Task<(IReadOnlyList<RolePrivilege> Rows, bool Truncated)> GetPrivilegesAsync(
        IEnumerable<string>? roleIdentifiers, string? privilegeIdentifier, int maxRows, CancellationToken ct, string? search = null)
    {
        var binding = await _resolver.ResolveAsync(SecurityEntities.RolePrivileges, ct).ConfigureAwait(false);
        var extra = ODataQuery.And(
            privilegeIdentifier is null ? null : ODataQuery.Eq(binding.Field("SecurityPrivilegeIdentifier"), privilegeIdentifier),
            string.IsNullOrWhiteSpace(search) ? null
                : ODataQuery.Like(binding.Field("SecurityPrivilegeIdentifier"), search) + " or " +
                  ODataQuery.Like(binding.Field("SecurityPrivilegeName"), search));
        var filters = BuildFilters(binding, "SecurityRoleIdentifier", roleIdentifiers, string.IsNullOrEmpty(extra) ? null : extra);

        var (rows, truncated) = await QueryChunkedAsync(binding, filters, maxRows, ct).ConfigureAwait(false);
        return (rows.Select(r => new RolePrivilege(
            r.Str("SecurityRoleIdentifier"), r.Str("SecurityRoleName"),
            r.Str("SecurityPrivilegeIdentifier"), r.Str("SecurityPrivilegeName"))).ToList(), truncated);
    }

    public async Task<(IReadOnlyList<RolePermission> Rows, bool Truncated)> GetPermissionsAsync(
        IEnumerable<string>? roleIdentifiers, string? resourceName, string? resourceType, int maxRows, CancellationToken ct)
    {
        var binding = await _resolver.ResolveAsync(SecurityEntities.RolePermissions, ct).ConfigureAwait(false);

        string? extra = ODataQuery.And(
            string.IsNullOrWhiteSpace(resourceName) ? null : ResourceNameFilter(binding.Field("ResourceName"), resourceName.Trim()),
            string.IsNullOrWhiteSpace(resourceType) ? null : ODataQuery.Eq(binding.Field("ResourceType"), resourceType));

        var filters = BuildFilters(binding, "SecurityRoleIdentifier", roleIdentifiers, string.IsNullOrEmpty(extra) ? null : extra);
        if (filters.Count == 1 && filters[0] is null)
            throw new McpException("Permission queries must be filtered by role and/or resource name; the entity is too large to scan.");

        var (rows, truncated) = await QueryChunkedAsync(binding, filters, maxRows, ct).ConfigureAwait(false);
        return (rows.Select(r => new RolePermission(
            RoleIdentifier: r.Str("SecurityRoleIdentifier"),
            RoleName: r.Str("SecurityRoleName"),
            ResourceName: r.Str("ResourceName"),
            ResourceType: r.Str("ResourceType"),
            ReadAccess: r.Str("ReadAccess"),
            UpdateAccess: r.Str("UpdateAccess"),
            CreateAccess: r.Str("CreateAccess"),
            DeleteAccess: r.Str("DeleteAccess"),
            CorrectAccess: r.Str("CorrectAccess"),
            InvokeAccess: r.Str("InvokeAccess"),
            LicenseType: r.Str("UserLicenseType"))).ToList(), truncated);
    }

    /// <summary>
    /// Data entities appear once per channel ("1$NAME" data services, "2$NAME" data management) plus an unprefixed row.
    /// A plain name matches all three; a name that already has a prefix or a wildcard ('*' is D365's eq wildcard) is used as-is.
    /// </summary>
    private static string ResourceNameFilter(string field, string name)
    {
        if (name.Contains('*') || name.Contains('$')) return ODataQuery.Eq(field, name);
        return ODataQuery.AnyEq(field, [name, AccessLevels.DataServicesPrefix + name, AccessLevels.DataManagementPrefix + name]);
    }

    // ------------------------------------------------------------------ lookups & graph helpers

    /// <summary>Finds a role by identifier or name (exact first, then partial). Throws a model-friendly error if ambiguous.</summary>
    public async Task<RoleInfo> ResolveRoleAsync(string roleIdOrName, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(roleIdOrName)) throw new McpException("A role identifier or name is required.");
        var roles = await GetRolesAsync(ct).ConfigureAwait(false);
        var input = roleIdOrName.Trim();

        var exact = roles.FirstOrDefault(r => r.Identifier.Equals(input, StringComparison.OrdinalIgnoreCase))
                    ?? roles.FirstOrDefault(r => r.Name.Equals(input, StringComparison.OrdinalIgnoreCase));
        if (exact is not null) return exact;

        var partial = roles.Where(r => r.Identifier.Contains(input, StringComparison.OrdinalIgnoreCase) ||
                                       r.Name.Contains(input, StringComparison.OrdinalIgnoreCase)).Take(11).ToList();
        return partial.Count switch
        {
            1 => partial[0],
            0 => throw new McpException($"No security role matches '{input}'. Use list_security_roles to search the catalog."),
            _ => throw new McpException($"'{input}' matches multiple roles: " +
                                        string.Join("; ", partial.Take(10).Select(r => $"{r.Name} [{r.Identifier}]")) +
                                        ". Pass the exact identifier.")
        };
    }

    public async Task<UserInfo> ResolveUserAsync(string userIdOrName, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(userIdOrName)) throw new McpException("A user id, alias, email, or name is required.");
        var users = await GetUsersAsync(ct).ConfigureAwait(false);
        var input = userIdOrName.Trim();

        var exact = users.FirstOrDefault(u => u.UserId.Equals(input, StringComparison.OrdinalIgnoreCase))
                    ?? users.FirstOrDefault(u => u.Alias.Equals(input, StringComparison.OrdinalIgnoreCase) ||
                                                 u.Email.Equals(input, StringComparison.OrdinalIgnoreCase))
                    ?? users.FirstOrDefault(u => u.UserName.Equals(input, StringComparison.OrdinalIgnoreCase));
        if (exact is not null) return exact;

        var partial = users.Where(u => u.UserId.Contains(input, StringComparison.OrdinalIgnoreCase) ||
                                       u.UserName.Contains(input, StringComparison.OrdinalIgnoreCase) ||
                                       u.Email.Contains(input, StringComparison.OrdinalIgnoreCase)).Take(11).ToList();
        return partial.Count switch
        {
            1 => partial[0],
            0 => throw new McpException($"No D365 user matches '{input}'. Use search_users to look them up."),
            _ => throw new McpException($"'{input}' matches multiple users: " +
                                        string.Join("; ", partial.Take(10).Select(u => $"{u.UserName} [{u.UserId}]")) +
                                        ". Pass the exact UserId.")
        };
    }

    /// <summary>Expands roles through sub-role nesting (any depth, cycle-safe). Returns role id -> inheritance chain.</summary>
    public async Task<Dictionary<string, string>> ExpandRolesAsync(IEnumerable<string> roleIdentifiers, CancellationToken ct)
    {
        var subRoles = await GetSubRolesAsync(ct).ConfigureAwait(false);
        var children = subRoles.ToLookup(s => s.ParentRoleIdentifier, StringComparer.OrdinalIgnoreCase);

        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var queue = new Queue<(string Id, string Chain)>();
        foreach (var id in roleIdentifiers)
            if (result.TryAdd(id, "direct")) queue.Enqueue((id, id));

        while (queue.Count > 0)
        {
            var (id, chain) = queue.Dequeue();
            foreach (var child in children[id])
            {
                var childChain = $"{chain} > {child.SubRoleIdentifier}";
                if (result.TryAdd(child.SubRoleIdentifier, childChain)) queue.Enqueue((child.SubRoleIdentifier, childChain));
            }
        }
        return result;
    }

    /// <summary>All roles that contain the given roles directly or through nested sub-roles (reverse of ExpandRolesAsync).</summary>
    public async Task<HashSet<string>> AncestorRolesAsync(IEnumerable<string> roleIdentifiers, CancellationToken ct)
    {
        var subRoles = await GetSubRolesAsync(ct).ConfigureAwait(false);
        var parents = subRoles.ToLookup(s => s.SubRoleIdentifier, StringComparer.OrdinalIgnoreCase);

        var result = new HashSet<string>(roleIdentifiers, StringComparer.OrdinalIgnoreCase);
        var queue = new Queue<string>(result);
        while (queue.Count > 0)
            foreach (var p in parents[queue.Dequeue()])
                if (result.Add(p.ParentRoleIdentifier)) queue.Enqueue(p.ParentRoleIdentifier);
        return result;
    }

    /// <summary>Effective roles for a user: enabled direct assignments plus nested sub-roles.</summary>
    public async Task<IReadOnlyList<EffectiveRole>> GetEffectiveRolesAsync(string userId, bool includeDisabled, CancellationToken ct)
    {
        var assignments = await GetAssignmentsAsync(ct).ConfigureAwait(false);
        var direct = assignments
            .Where(a => a.UserId.Equals(userId, StringComparison.OrdinalIgnoreCase))
            .Where(a => includeDisabled || !a.AssignmentStatus.Equals("Disabled", StringComparison.OrdinalIgnoreCase))
            .Select(a => a.RoleIdentifier);

        var expanded = await ExpandRolesAsync(direct, ct).ConfigureAwait(false);
        var roles = (await GetRolesAsync(ct).ConfigureAwait(false))
            .ToDictionary(r => r.Identifier, StringComparer.OrdinalIgnoreCase);

        return expanded
            .Select(kv => roles.TryGetValue(kv.Key, out var r)
                ? new EffectiveRole(r.Identifier, r.Name, r.LicenseType, kv.Value)
                : new EffectiveRole(kv.Key, kv.Key, string.Empty, kv.Value))
            .OrderBy(e => e.Source == "direct" ? 0 : 1).ThenBy(e => e.RoleName)
            .ToList();
    }

    public void ClearCache()
    {
        _cache.Clear();
        _resolver.Reset();
    }

    public IReadOnlyList<CacheEntryStatus> CacheStatus() =>
        _cache.Select(kv => new CacheEntryStatus(kv.Key, kv.Value.LoadedAt, kv.Value.RowCount, kv.Value.Truncated))
              .OrderBy(c => c.Dataset).ToList();

    // ------------------------------------------------------------------ internals

    private sealed class CacheEntry
    {
        public required Lazy<Task<object>> Load { get; init; }
        public DateTimeOffset LoadedAt { get; init; }
        public int RowCount { get; set; }
        public bool Truncated { get; set; }
    }

    private async Task<IReadOnlyList<T>> CachedAsync<T>(SecurityEntityDefinition def, Func<ODataRow, T> map, CancellationToken ct)
    {
        var key = def.Key;
        while (true)
        {
            var entry = _cache.GetOrAdd(key, _ => new CacheEntry { Load = new Lazy<Task<object>>(LoadAsync), LoadedAt = DateTimeOffset.UtcNow });

            if (DateTimeOffset.UtcNow - entry.LoadedAt > _ttl && entry.Load.IsValueCreated && entry.Load.Value.IsCompleted)
            {
                _cache.TryRemove(new KeyValuePair<string, CacheEntry>(key, entry));
                continue;
            }

            try
            {
                var result = (IReadOnlyList<T>)await entry.Load.Value.WaitAsync(ct).ConfigureAwait(false);
                entry.RowCount = result.Count;
                return result;
            }
            catch when (!ct.IsCancellationRequested)
            {
                // Don't cache failures.
                _cache.TryRemove(new KeyValuePair<string, CacheEntry>(key, entry));
                throw;
            }

            async Task<object> LoadAsync()
            {
                // Loads are shared across callers, so they must not be cancelled by any single caller's token.
                var binding = await _resolver.ResolveAsync(def, CancellationToken.None).ConfigureAwait(false);
                var data = await _odata.QueryAsync(binding.SetName, new ODataQuery(), null, CancellationToken.None).ConfigureAwait(false);
                if (data.Truncated)
                {
                    _logger.LogWarning("{Set} was truncated at {Rows} rows; raise D365:MaxRowsPerQuery for complete analysis", binding.SetName, data.Rows.Count);
                    if (_cache.TryGetValue(key, out var e)) e.Truncated = true;
                }
                return data.Rows.Select(map).ToList();
            }
        }
    }

    /// <summary>Builds one filter per chunk of role identifiers (keeps URLs short), AND-ed with an optional extra clause.</summary>
    private static List<string?> BuildFilters(EntityBinding binding, string roleField, IEnumerable<string>? roleIds, string? extra)
    {
        var ids = roleIds?.Where(r => !string.IsNullOrWhiteSpace(r)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (ids is null || ids.Count == 0) return [extra];

        return ids.Chunk(FilterChunkSize)
                  .Select(chunk => (string?)ODataQuery.And(ODataQuery.AnyEq(binding.Field(roleField), chunk), extra))
                  .ToList();
    }

    private async Task<(List<ODataRow> Rows, bool Truncated)> QueryChunkedAsync(
        EntityBinding binding, List<string?> filters, int maxRows, CancellationToken ct)
    {
        var rows = new List<ODataRow>();
        bool truncated = false;
        foreach (var filter in filters)
        {
            int remaining = maxRows - rows.Count;
            if (remaining <= 0) { truncated = true; break; }
            var page = await _odata.QueryAsync(binding.SetName, new ODataQuery { Filter = filter }, remaining, ct).ConfigureAwait(false);
            rows.AddRange(page.Rows);
            truncated |= page.Truncated;
        }
        return (rows, truncated);
    }
}
