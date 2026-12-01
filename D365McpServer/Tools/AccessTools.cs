using System.ComponentModel;
using D365McpServer.Security;
using ModelContextProtocol.Server;

namespace D365McpServer.Tools;

public sealed record SodRuleList(int Count, int ActiveCount, string Limitation, IReadOnlyList<SodRule> Rules);

public sealed record SodConflictList(int Count, IReadOnlyList<SodConflict> Conflicts);

[McpServerToolType]
public sealed class AccessTools(SecurityDataService data, SecurityAnalysisService analysis)
{
    [McpServerTool(Name = "find_access", Title = "Who has access to…",
        ReadOnly = true, Idempotent = true, Destructive = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Answers 'who can do X?'. Given a role, duty, privilege, or securable resource (table, menu item, etc.), returns " +
                 "every role that grants it (directly or by containing a granting sub-role) and every user holding one of those roles. " +
                 "Users who only get it through System administrator are counted separately (set includeSystemAdministrators to list them). " +
                 "For resources, explicit Deny permissions are applied (Deny overrides Grant), and users blocked by a Deny are reported separately. " +
                 "A plain data entity name matches both the Data services (OData) and Data management (DMF) channels.")]
    public Task<AccessHolders> FindAccess(
        [Description("What identifier refers to: 'role', 'duty', 'privilege', or 'resource'.")] string kind,
        [Description("AOT identifier, e.g. VendVendorMasterMaintain (duty), VendTableMaintain (privilege), VendTable or VendTableListPage (resource). Resource supports '*' wildcards.")] string identifier,
        [Description("For kind=resource only: minimum access level (Read, Update, Create, Correct, Delete, Invoke). Default: any access.")] string? minimumAccess = null,
        [Description("Also list users who only have access via System administrator. Default false (they are counted instead).")] bool includeSystemAdministrators = false,
        [Description("Maximum privilege/permission rows to scan. Default 20000.")] int maxRows = 20000,
        CancellationToken cancellationToken = default) =>
        ToolGuard.RunAsync(() => analysis.FindAccessAsync(kind, identifier, minimumAccess, includeSystemAdministrators, ToolGuard.Clamp(maxRows, 1, 50000), cancellationToken));

    [McpServerTool(Name = "list_sod_rules", Title = "List SoD rules",
        ReadOnly = true, Idempotent = true, Destructive = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Lists this environment's own segregation of duties rules (SystemSegregationOfDutiesRuleEntity): the two conflicting " +
                 "duties, severity, risk, mitigation, and validity dates.")]
    public Task<SodRuleList> ListSodRules(
        [Description("Only rules currently in their validity window. Default false.")] bool activeOnly = false,
        CancellationToken cancellationToken = default) =>
        ToolGuard.RunAsync(async () =>
        {
            var (rules, limitation) = await data.GetSodRulesWithFallbackAsync(cancellationToken);
            var list = rules.Where(r => !activeOnly || r.IsActive).OrderBy(r => r.Name).ToList();
            return new SodRuleList(list.Count, rules.Count(r => r.IsActive), limitation ?? string.Empty, list);
        });

    [McpServerTool(Name = "list_sod_conflicts", Title = "List logged SoD conflicts",
        ReadOnly = true, Idempotent = true, Destructive = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Lists SoD conflicts D365 has logged (SystemSegregationOfDutiesConflictEntity) - conflicts raised during role " +
                 "assignment, with override reason and resolution. Note: this is only what D365 recorded; use evaluate_sod to find " +
                 "violations that exist today regardless of logging.")]
    public Task<SodConflictList> ListSodConflicts(
        [Description("Optional UserId filter.")] string? userId = null,
        [Description("Optional rule name filter (partial match).")] string? rule = null,
        CancellationToken cancellationToken = default) =>
        ToolGuard.RunAsync(async () =>
        {
            var list = (await data.GetSodConflictsAsync(cancellationToken))
                .Where(c => string.IsNullOrWhiteSpace(userId) || c.UserId.Equals(userId, StringComparison.OrdinalIgnoreCase))
                .Where(c => string.IsNullOrWhiteSpace(rule) || c.RuleName.Contains(rule, StringComparison.OrdinalIgnoreCase))
                .OrderBy(c => c.UserId).ThenBy(c => c.RuleName).ToList();
            return new SodConflictList(list.Count, list);
        });

    [McpServerTool(Name = "evaluate_sod", Title = "Evaluate SoD violations",
        ReadOnly = true, Idempotent = true, Destructive = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Evaluates current role assignments against this environment's own SoD rules at the duty level (including duties " +
                 "inherited through sub-roles). Returns each violating user, the rule, which roles grant each side of the conflict, and " +
                 "whether D365 has the conflict on record. Evaluate one user, or all users when user is omitted.")]
    public Task<SodEvaluation> EvaluateSod(
        [Description("Optional user (UserId, alias, email or name). Omit to evaluate everyone.")] string? user = null,
        [Description("When evaluating everyone, skip disabled users. Default true.")] bool enabledUsersOnly = true,
        [Description("Optional minimum severity: Low, Medium, High, Critical.")] string? minimumSeverity = null,
        CancellationToken cancellationToken = default) =>
        ToolGuard.RunAsync(() => analysis.EvaluateSodAsync(user, enabledUsersOnly, minimumSeverity, cancellationToken));

    [McpServerTool(Name = "get_license_summary", Title = "Role-based license summary",
        ReadOnly = true, Idempotent = true, Destructive = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Summarises users by the highest license type declared on their effective roles, and ranks the roles that push " +
                 "users onto Enterprise/Activity tiers. Use for license optimisation conversations; it is a role-design view, not the " +
                 "official entitlement report.")]
    public Task<LicenseSummary> GetLicenseSummary(
        [Description("Only enabled users. Default true.")] bool enabledUsersOnly = true,
        [Description("Include the per-user list. Default false (summary only).")] bool includeUsers = false,
        CancellationToken cancellationToken = default) =>
        ToolGuard.RunAsync(() => analysis.GetLicenseSummaryAsync(enabledUsersOnly, includeUsers, cancellationToken));
}
