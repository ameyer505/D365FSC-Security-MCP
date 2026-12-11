using System.ComponentModel;
using System.Reflection;
using D365McpServer.Configuration;
using D365McpServer.OData;
using D365McpServer.Security;
using ModelContextProtocol;
using ModelContextProtocol.Server;

namespace D365McpServer.Tools;

public sealed record EntityBindingStatus(string Entity, string DmfEntity, string EntitySet, string Status);

public sealed record ServerStatus(
    string ServerVersion,
    string Environment,
    string AuthMode,
    IReadOnlyList<EntityBindingStatus> Entities,
    IReadOnlyList<CacheEntryStatus> Cache,
    bool CacheCleared);

public sealed record EntitySetList(int Total, int Returned, IReadOnlyList<string> EntitySets);

public sealed record RawODataResult(string Path, bool Truncated, string Body);

[McpServerToolType]
public sealed class DiagnosticsTools(
    D365Options options,
    ODataClient odata,
    EntitySetResolver resolver,
    SecurityDataService data)
{
    [McpServerTool(Name = "get_server_status", Title = "Server status / connectivity check",
        ReadOnly = true, Idempotent = false, Destructive = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Checks connectivity and shows which OData entity set each security entity is mapped to, plus cache state. " +
                 "Set validate=true to resolve every entity now (good first call against a new environment). " +
                 "Set clearCache=true to force fresh data on the next call (e.g. after role changes in D365).")]
    public Task<ServerStatus> GetServerStatus(
        [Description("Resolve and probe all nine security entities now. Default false.")] bool validate = false,
        [Description("Drop cached data and entity mappings. Default false.")] bool clearCache = false,
        CancellationToken cancellationToken = default) =>
        ToolGuard.RunAsync(async () =>
        {
            if (clearCache) data.ClearCache();

            var statuses = new List<EntityBindingStatus>();
            foreach (var def in SecurityEntities.All)
            {
                var existing = resolver.ResolvedBindings.FirstOrDefault(b => b.Definition.Key == def.Key);
                if (existing is null && validate)
                {
                    try
                    {
                        existing = await resolver.ResolveAsync(def, cancellationToken);
                    }
                    catch (McpException ex)
                    {
                        statuses.Add(new EntityBindingStatus(def.Key, def.DmfEntityName, string.Empty, "ERROR: " + ex.Message));
                        continue;
                    }
                }
                statuses.Add(existing is null
                    ? new EntityBindingStatus(def.Key, def.DmfEntityName, string.Empty, "not resolved yet")
                    : new EntityBindingStatus(def.Key, def.DmfEntityName, existing.SetName, "ok (" + existing.Source + ")"));
            }

            var version = typeof(DiagnosticsTools).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "dev";
            return new ServerStatus(version.Split('+')[0], options.ResourceUrl, options.AuthMode.ToString(), statuses, data.CacheStatus(), clearCache);
        });

    [McpServerTool(Name = "discover_entity_sets", Title = "Discover OData entity sets",
        ReadOnly = true, Idempotent = true, Destructive = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Lists entity sets published by this environment's OData service document, filtered by keyword " +
                 "(e.g. 'Security', 'User', 'Segregation'). Use to find entities for run_odata_query or to fix entity mappings.")]
    public Task<EntitySetList> DiscoverEntitySets(
        [Description("Case-insensitive substring filter. Default 'Security'.")] string? keyword = "Security",
        [Description("Maximum names to return. Default 200.")] int top = 200,
        CancellationToken cancellationToken = default) =>
        ToolGuard.RunAsync(async () =>
        {
            var all = await resolver.GetServiceDocumentAsync(cancellationToken);
            var matches = all.Where(n => string.IsNullOrWhiteSpace(keyword) || n.Contains(keyword, StringComparison.OrdinalIgnoreCase))
                             .OrderBy(n => n, StringComparer.OrdinalIgnoreCase).ToList();
            return new EntitySetList(matches.Count, Math.Min(matches.Count, top), matches.Take(ToolGuard.Clamp(top, 1, 5000)).ToList());
        });

    [McpServerTool(Name = "run_odata_query", Title = "Run read-only OData query",
        ReadOnly = true, Idempotent = true, Destructive = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Power-user escape hatch: executes a read-only GET against /data/ and returns the raw JSON (truncated). " +
                 "Provide the path and query after '/data/', e.g. \"SystemUsers?$filter=Enabled eq true&$select=UserID,UserName&$top=20\". " +
                 "Always include $top and $select. Prefer the purpose-built tools when they cover the question.")]
    public Task<RawODataResult> RunODataQuery(
        [Description("Entity set path plus query string, relative to /data/.")] string odataPath,
        [Description("Maximum characters of JSON to return (1000-200000). Default 50000.")] int maxChars = 50000,
        CancellationToken cancellationToken = default) =>
        ToolGuard.RunAsync(async () =>
        {
            var path = (odataPath ?? string.Empty).Trim().TrimStart('/');
            if (path.StartsWith("data/", StringComparison.OrdinalIgnoreCase)) path = path[5..];

            if (string.IsNullOrWhiteSpace(path))
                throw new McpException("odataPath is required, e.g. \"SystemUsers?$top=10\".");
            // Only the part before '?' decides where the request goes; a filter value may legitimately contain "://" or "..".
            var target = path.Split('?', 2)[0];
            if (target.Contains("://", StringComparison.Ordinal) || target.StartsWith("//", StringComparison.Ordinal) || target.Contains("..", StringComparison.Ordinal))
                throw new McpException("odataPath must be relative to /data/ (no absolute URLs or '..').");
            if (path.StartsWith("$batch", StringComparison.OrdinalIgnoreCase) || path.StartsWith("$metadata", StringComparison.OrdinalIgnoreCase))
                throw new McpException("$batch and $metadata are not allowed ($metadata is hundreds of MB). Use discover_entity_sets instead.");

            var (body, truncated) = await odata.GetRawAsync(path, ToolGuard.Clamp(maxChars, 1000, 200_000), cancellationToken);
            return new RawODataResult(path, truncated, body);
        });
}
