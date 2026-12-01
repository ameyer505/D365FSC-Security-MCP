namespace D365McpServer.Security;

/// <summary>
/// Interprets permission values from SystemSecurityPermissionEntity.
/// Each access type (Read, Update, Create, Delete, Correct, Invoke) is tri-state:
///   Unset (0) - neither grants nor denies; a grant from another role/duty/privilege is honoured.
///   Grant (1) - grants that access type.
///   Deny  (2) - explicitly denies that access type and overrides any grant from any other role.
/// OData returns the numeric values; DMF exports and the Security configuration form show the labels.
/// </summary>
public static class AccessLevels
{
    // Ordered weakest -> strongest. Matches the F&SC CRUD + Correct model; Invoke applies to actions/menu items.
    public static readonly string[] Ordered = ["Read", "Update", "Create", "Correct", "Delete", "Invoke"];

    public enum State { Unset, Grant, Deny }

    public static State Parse(string? value) => value?.Trim().ToLowerInvariant() switch
    {
        "1" or "grant" or "allow" or "yes" or "true" => State.Grant,
        "2" or "deny" => State.Deny,
        _ => State.Unset
    };

    public static bool IsGranted(string? value) => Parse(value) == State.Grant;
    public static bool IsDenied(string? value) => Parse(value) == State.Deny;

    /// <summary>Access types and their raw values for one permission row, in <see cref="Ordered"/> order.</summary>
    public static IEnumerable<(string Type, string Value)> Values(RolePermission p) =>
    [
        ("Read", p.ReadAccess), ("Update", p.UpdateAccess), ("Create", p.CreateAccess),
        ("Correct", p.CorrectAccess), ("Delete", p.DeleteAccess), ("Invoke", p.InvokeAccess)
    ];

    public static HashSet<string> GrantedTypes(RolePermission p) =>
        Values(p).Where(v => IsGranted(v.Value)).Select(v => v.Type).ToHashSet(StringComparer.OrdinalIgnoreCase);

    public static HashSet<string> DeniedTypes(RolePermission p) =>
        Values(p).Where(v => IsDenied(v.Value)).Select(v => v.Type).ToHashSet(StringComparer.OrdinalIgnoreCase);

    /// <summary>Highest granted access type in a set ("None" when empty).</summary>
    public static string Highest(IReadOnlySet<string> granted)
    {
        string highest = "None";
        foreach (var level in Ordered.Take(5)) if (granted.Contains(level)) highest = level;
        if (highest == "None" && granted.Contains("Invoke")) highest = "Invoke";
        return highest;
    }

    public static string Highest(RolePermission p) => Highest(GrantedTypes(p));

    /// <summary>
    /// True when <paramref name="granted"/> satisfies <paramref name="minimum"/>. CRUD levels are cumulative
    /// (Read &lt; Update &lt; Create &lt; Correct &lt; Delete): the minimum or anything above it counts. Invoke is checked on its own.
    /// </summary>
    public static bool Meets(IReadOnlySet<string> granted, string? minimum)
    {
        if (string.IsNullOrWhiteSpace(minimum)) return granted.Count > 0;
        if (minimum.Equals("Invoke", StringComparison.OrdinalIgnoreCase)) return granted.Contains("Invoke");
        int want = Array.FindIndex(Ordered, o => o.Equals(minimum, StringComparison.OrdinalIgnoreCase));
        if (want < 0) throw new ArgumentException($"Unknown access level '{minimum}'. Use one of: {string.Join(", ", Ordered)}.");
        return Ordered.Skip(want).Take(5 - want).Any(granted.Contains);
    }

    public static bool Meets(RolePermission p, string? minimum) => Meets(GrantedTypes(p), minimum);

    // ---- data entity channels: D365 stores separate permissions for OData and DMF access to the same entity.

    // Prefix -> channel. Change here if confirmed otherwise.
    public const string DataServicesPrefix = "1$";
    public const string DataManagementPrefix = "2$";

    public static (string BaseName, string Channel) SplitResourceName(string resourceName)
    {
        if (resourceName.StartsWith(DataServicesPrefix, StringComparison.Ordinal))
            return (resourceName[DataServicesPrefix.Length..], "Data services (OData)");
        if (resourceName.StartsWith(DataManagementPrefix, StringComparison.Ordinal))
            return (resourceName[DataManagementPrefix.Length..], "Data management (DMF)");
        return (resourceName, string.Empty);
    }
}

/// <summary>Ranks the UserLicenseType declared on roles so we can find a user's highest role-implied license.</summary>
public static class LicenseTiers
{
    // Role-declared license types, lowest -> highest. Unknown values rank 0 but are still reported verbatim.
    private static readonly (string Key, int Rank)[] Ranks =
    [
        ("none", 0), ("server", 0),
        ("selfserve", 1), ("selfservice", 1),
        ("universal", 2), ("teammembers", 2), ("teammember", 2),
        ("activity", 3), ("operationsactivity", 3),
        ("enterprise", 4), ("operations", 4), ("finance", 4), ("supplychainmanagement", 4), ("commerce", 4), ("projectoperations", 4), ("humanresources", 4)
    ];

    public static int Rank(string? licenseType)
    {
        if (string.IsNullOrWhiteSpace(licenseType)) return 0;
        var key = new string(licenseType.Where(char.IsLetter).ToArray()).ToLowerInvariant();
        foreach (var (k, r) in Ranks) if (k == key) return r;
        return 0;
    }

    public static string Highest(IEnumerable<string> licenseTypes)
    {
        string best = "None";
        int bestRank = -1;
        foreach (var lt in licenseTypes)
        {
            int r = Rank(lt);
            if (r > bestRank) { bestRank = r; best = string.IsNullOrWhiteSpace(lt) ? "None" : lt; }
        }
        return best;
    }
}
