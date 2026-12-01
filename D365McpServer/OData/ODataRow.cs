using System.Globalization;
using System.Text.Json;

namespace D365McpServer.OData;

/// <summary>
/// One OData entity row, keyed case-insensitively so we're tolerant of casing differences between
/// D365 versions (e.g. UserId vs UserID). Values are kept as <see cref="JsonElement"/> and read via typed helpers.
/// </summary>
public sealed class ODataRow
{
    private readonly Dictionary<string, JsonElement> _values;

    public ODataRow(JsonElement obj)
    {
        _values = new Dictionary<string, JsonElement>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in obj.EnumerateObject())
        {
            if (p.Name.StartsWith('@')) continue; // @odata.etag etc.
            _values[p.Name] = p.Value.Clone();
        }
    }

    public IEnumerable<string> FieldNames => _values.Keys;

    public bool Has(string field) => _values.ContainsKey(field);

    /// <summary>Returns the first non-empty string among the candidate field names.</summary>
    public string Str(params string[] fields)
    {
        foreach (var f in fields)
        {
            if (!_values.TryGetValue(f, out var v)) continue;
            var s = v.ValueKind switch
            {
                JsonValueKind.String => v.GetString(),
                JsonValueKind.Number => v.GetRawText(),
                JsonValueKind.True => "true",
                JsonValueKind.False => "false",
                _ => null
            };
            if (!string.IsNullOrEmpty(s)) return s;
        }
        return string.Empty;
    }

    /// <summary>Reads booleans that D365 may expose as Edm.Boolean or as a NoYes enum string.</summary>
    public bool Bool(string field)
    {
        if (!_values.TryGetValue(field, out var v)) return false;
        return v.ValueKind switch
        {
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            JsonValueKind.Number => v.TryGetInt32(out var i) && i != 0,
            JsonValueKind.String => v.GetString() is { } s &&
                                    (s.Equals("Yes", StringComparison.OrdinalIgnoreCase) ||
                                     s.Equals("true", StringComparison.OrdinalIgnoreCase) ||
                                     s == "1"),
            _ => false
        };
    }

    public DateTimeOffset? Date(string field)
    {
        var s = Str(field);
        return DateTimeOffset.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var d) ? d : null;
    }

    public Dictionary<string, JsonElement> ToDictionary() => new(_values, StringComparer.OrdinalIgnoreCase);
}
