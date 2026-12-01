using System.Collections.Concurrent;
using D365McpServer.Configuration;
using D365McpServer.OData;
using Microsoft.Extensions.Logging;
using ModelContextProtocol;

namespace D365McpServer.Security;

/// <summary>A resolved OData entity set plus the exact field casing observed in this environment.</summary>
public sealed class EntityBinding
{
    private readonly Dictionary<string, string> _fields;

    public EntityBinding(SecurityEntityDefinition definition, string setName, string source, IEnumerable<string> observedFields)
    {
        Definition = definition;
        SetName = setName;
        Source = source;
        _fields = observedFields.Distinct(StringComparer.OrdinalIgnoreCase)
                                .ToDictionary(f => f, f => f, StringComparer.OrdinalIgnoreCase);
    }

    public SecurityEntityDefinition Definition { get; }
    public string SetName { get; }
    /// <summary>"config", "candidate" or "discovered".</summary>
    public string Source { get; }

    /// <summary>Returns the field name with the casing this environment actually uses (needed for $filter).</summary>
    public string Field(string canonical) => _fields.TryGetValue(canonical, out var actual) ? actual : canonical;
}

/// <summary>
/// Maps each logical security entity to its OData entity set: config override → known candidates → keyword discovery
/// over the service document. Each candidate is probed with $top=1 to confirm it exposes the fields we depend on.
/// </summary>
public sealed class EntitySetResolver
{
    private readonly ODataClient _odata;
    private readonly D365Options _options;
    private readonly ILogger<EntitySetResolver> _logger;
    private readonly ConcurrentDictionary<string, EntityBinding> _bindings = new(StringComparer.OrdinalIgnoreCase);
    private readonly SemaphoreSlim _gate = new(1, 1);
    private IReadOnlyList<string>? _serviceDocument;

    public EntitySetResolver(ODataClient odata, D365Options options, ILogger<EntitySetResolver> logger)
    {
        _odata = odata;
        _options = options;
        _logger = logger;
    }

    public IReadOnlyCollection<EntityBinding> ResolvedBindings => _bindings.Values.ToList();

    public async Task<EntityBinding> ResolveAsync(SecurityEntityDefinition def, CancellationToken ct)
    {
        if (_bindings.TryGetValue(def.Key, out var cached)) return cached;

        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_bindings.TryGetValue(def.Key, out cached)) return cached;
            var binding = await ResolveCoreAsync(def, ct).ConfigureAwait(false);
            _bindings[def.Key] = binding;
            _logger.LogInformation("Resolved {Entity} -> {Set} ({Source})", def.DmfEntityName, binding.SetName, binding.Source);
            return binding;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<IReadOnlyList<string>> GetServiceDocumentAsync(CancellationToken ct) =>
        _serviceDocument ??= await _odata.GetEntitySetNamesAsync(ct).ConfigureAwait(false);

    public void Reset()
    {
        _bindings.Clear();
        _serviceDocument = null;
    }

    private async Task<EntityBinding> ResolveCoreAsync(SecurityEntityDefinition def, CancellationToken ct)
    {
        // 1. Explicit configuration always wins (no probe validation - the admin knows best).
        if (_options.EntitySets.TryGetValue(def.Key, out var configured) && !string.IsNullOrWhiteSpace(configured))
        {
            var probe = await ProbeAsync(configured, ct).ConfigureAwait(false);
            if (probe.Error is not null)
                throw new McpException(
                    $"D365:EntitySets:{def.Key} is set to '{configured}', but that entity set returned {probe.Error}. " +
                    "Overrides must be OData entity set names (e.g. SystemUsers), not data entity names (e.g. SystemUserEntity). " +
                    "Clear the override to use auto-discovery, or pick a name from discover_entity_sets.");
            if (probe.Fields is not null)
            {
                var fieldSet = new HashSet<string>(probe.Fields, StringComparer.OrdinalIgnoreCase);
                var missing = def.RequiredFields.Where(f => !fieldSet.Contains(f)).ToList();
                if (missing.Count > 0)
                    throw new McpException(
                        $"D365:EntitySets:{def.Key} is set to '{configured}', but it is missing expected fields: {string.Join(", ", missing)}. " +
                        "Clear the override to use auto-discovery.");
            }
            return new EntityBinding(def, configured, "config", probe.Fields ?? def.RequiredFields);
        }

        var serviceDoc = await GetServiceDocumentAsync(ct).ConfigureAwait(false);
        var available = new HashSet<string>(serviceDoc, StringComparer.OrdinalIgnoreCase);

        // 2. Known candidate names, then 3. keyword discovery.
        var candidates = def.CandidateSetNames
            .Where(available.Contains)
            .Select(n => (Name: serviceDoc.First(s => s.Equals(n, StringComparison.OrdinalIgnoreCase)), Source: "candidate"))
            .Concat(serviceDoc
                .Where(n => def.DiscoveryKeywords.All(k => n.Contains(k, StringComparison.OrdinalIgnoreCase)))
                .Where(n => !def.CandidateSetNames.Contains(n, StringComparer.OrdinalIgnoreCase))
                .OrderBy(n => n.Length)
                .Take(8)
                .Select(n => (Name: n, Source: "discovered")))
            .ToList();

        var rejected = new List<string>();
        foreach (var (name, source) in candidates)
        {
            var probe = await ProbeAsync(name, ct).ConfigureAwait(false);
            if (probe.Error is not null) { rejected.Add($"{name} ({probe.Error})"); continue; }

            if (probe.Fields is null)
            {
                // Empty entity set: can't verify fields. Accept exact candidates, skip fuzzy matches.
                if (source == "candidate") return new EntityBinding(def, name, source + " (empty, unverified)", def.RequiredFields);
                rejected.Add($"{name} (empty, unverified)");
                continue;
            }

            var fieldSet = new HashSet<string>(probe.Fields, StringComparer.OrdinalIgnoreCase);
            if (def.RequiredFields.All(fieldSet.Contains) && !def.ForbiddenFields.Any(fieldSet.Contains))
                return new EntityBinding(def, name, source, probe.Fields);

            rejected.Add($"{name} (fields don't match)");
        }

        throw new McpException(
            $"Could not find an OData entity set for {def.DmfEntityName} ('{def.DisplayName}'). " +
            (rejected.Count > 0 ? $"Tried: {string.Join(", ", rejected)}. " : "No candidates were published in the service document. ") +
            $"Confirm the entity is enabled for OData ('Public' = Yes) and the integration user can read it, or set D365:EntitySets:{def.Key} explicitly. " +
            "Use discover_entity_sets to list what this environment exposes.");
    }

    private async Task<(IReadOnlyList<string>? Fields, string? Error)> ProbeAsync(string setName, CancellationToken ct)
    {
        try
        {
            var result = await _odata.QueryAsync(setName + "?$top=1", new ODataQuery(), 1, ct).ConfigureAwait(false);
            return result.Rows.Count == 0 ? (null, null) : (result.Rows[0].FieldNames.ToList(), null);
        }
        catch (D365ODataException ex)
        {
            return (null, $"HTTP {(int)ex.StatusCode}");
        }
    }
}
