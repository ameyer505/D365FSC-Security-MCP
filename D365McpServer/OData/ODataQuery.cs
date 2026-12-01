using System.Text;

namespace D365McpServer.OData;

/// <summary>Small builder for D365 OData query strings with correct literal escaping.</summary>
public sealed class ODataQuery
{
    public string? Filter { get; init; }
    public string? Select { get; init; }
    public string? OrderBy { get; init; }
    public bool Count { get; init; }
    public bool CrossCompany { get; init; }

    public string ToQueryString()
    {
        var parts = new List<string>();
        if (!string.IsNullOrWhiteSpace(Filter)) parts.Add("$filter=" + Uri.EscapeDataString(Filter));
        if (!string.IsNullOrWhiteSpace(Select)) parts.Add("$select=" + Uri.EscapeDataString(Select));
        if (!string.IsNullOrWhiteSpace(OrderBy)) parts.Add("$orderby=" + Uri.EscapeDataString(OrderBy));
        if (Count) parts.Add("$count=true");
        if (CrossCompany) parts.Add("cross-company=true");
        return parts.Count == 0 ? string.Empty : "?" + string.Join('&', parts);
    }

    /// <summary>
    /// Builds <c>Field eq 'value'</c>. Single quotes are doubled per OData literal rules.
    /// D365 treats '*' inside an eq literal as a wildcard, so callers wanting an exact match should strip it.
    /// </summary>
    public static string Eq(string field, string value) => $"{field} eq '{Escape(value)}'";

    /// <summary>D365-specific "contains": eq with leading/trailing wildcards.</summary>
    public static string Like(string field, string value) => $"{field} eq '*{Escape(value.Trim('*'))}*'";

    /// <summary>OR-joins equality checks; keeps each request well under URL length limits by chunking upstream.</summary>
    public static string AnyEq(string field, IEnumerable<string> values) =>
        string.Join(" or ", values.Select(v => Eq(field, v)));

    public static string And(params string?[] clauses)
    {
        var present = clauses.Where(c => !string.IsNullOrWhiteSpace(c)).ToList();
        if (present.Count == 0) return string.Empty;
        if (present.Count == 1) return present[0]!;
        var sb = new StringBuilder();
        for (int i = 0; i < present.Count; i++)
        {
            if (i > 0) sb.Append(" and ");
            sb.Append('(').Append(present[i]).Append(')');
        }
        return sb.ToString();
    }

    public static string Escape(string value) => value.Replace("'", "''");
}
