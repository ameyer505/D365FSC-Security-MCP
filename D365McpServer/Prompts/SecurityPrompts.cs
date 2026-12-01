using System.ComponentModel;
using ModelContextProtocol.Server;

namespace D365McpServer.Prompts;

/// <summary>
/// Reusable review workflows exposed as MCP prompts (they show up as slash-style prompts in clients that support them).
/// Each one tells the model which tools to use and in what order, so results are consistent run to run.
/// </summary>
[McpServerPromptType]
public sealed class SecurityPrompts
{
    [McpServerPrompt(Name = "user_access_review", Title = "User access review")]
    [Description("Structured access review for one D365 user: roles, inherited access, SoD, license, and recommendations.")]
    public static string UserAccessReview(
        [Description("UserId, alias, email, or name of the user to review.")] string user) => $"""
        Perform a user access review in Dynamics 365 Finance & Supply Chain for: {user}

        1. Call get_user_access_profile for the user (includeDuties=false).
        2. For any role that looks broad, unusual, or license-heavy, call get_role_details on it.
        3. If the profile shows SoD violations, explain each one in business terms (what fraud or error it enables) and whether it is logged in D365.
        4. Summarise:
           - Effective access in plain English (what this person can actually do)
           - Risk rating (Low / Medium / High) with justification
           - License tier and which roles drive it
           - Concrete remediation steps (remove/replace roles, add mitigating controls)
        Be precise: cite role identifiers and duty identifiers exactly as returned by the tools.
        """;

    [McpServerPrompt(Name = "sod_risk_review", Title = "Segregation of duties review")]
    [Description("Environment-wide SoD review against the environment's own SoD rules.")]
    public static string SodRiskReview(
        [Description("Optional minimum severity to focus on: Low, Medium, High, Critical.")] string? minimumSeverity = null) => $"""
        Run a segregation of duties review for this D365 F&SC environment.

        1. Call list_sod_rules to understand which rules exist and which are active.
        2. Call evaluate_sod for all enabled users{(string.IsNullOrWhiteSpace(minimumSeverity) ? "" : $" with minimumSeverity={minimumSeverity}")}.
        3. Call list_sod_conflicts to compare what D365 has logged against what evaluate_sod found.
        4. Report:
           - Violations grouped by rule, with user counts and the roles that create each side of the conflict
           - Violations that are NOT in the conflict log (these bypassed or pre-date the rule)
           - System administrators (they conflict with everything)
           - The few role changes that would remove the most violations
        If there are no active rules, say so and suggest which standard duty pairs are commonly ruled (e.g. vendor maintenance vs vendor payments).
        """;

    [McpServerPrompt(Name = "license_optimization_review", Title = "License optimization review")]
    [Description("Find users whose role-declared license tier is higher than their likely need.")]
    public static string LicenseOptimizationReview() => """
        Review role-based licensing for this D365 F&SC environment.

        1. Call get_license_summary (enabledUsersOnly=true).
        2. For the top 3-5 license-driving roles, call get_role_details and consider whether a lower-tier role could cover the users' needs.
        3. Pick a few Enterprise-tier users and call get_user_access_profile to check whether a single role is pushing them up a tier.
        4. Report estimated opportunities (which users/roles), the caveat that role-declared license types are a design-time view,
           and recommend confirming with the User security governance license reports before changing assignments.
        """;

    [McpServerPrompt(Name = "role_design_review", Title = "Role design review")]
    [Description("Assess one role's design: scope, nesting, overlap, sensitive access, and license impact.")]
    public static string RoleDesignReview(
        [Description("Role identifier or name.")] string role,
        [Description("Optional role to compare against, e.g. the standard role a custom role was copied from.")] string? compareWith = null) => $"""
        Review the design of D365 security role: {role}

        1. Call get_role_details (includeDuties=true).
        2. Call get_role_permissions with includeRows=false to see the access shape by resource type, then drill into any resource types with Delete/Correct access.
        {(string.IsNullOrWhiteSpace(compareWith) ? "3. If the role looks like a copy of a standard role, use compare_roles against the closest standard role." : $"3. Call compare_roles between {role} and {compareWith} at duty level, then privilege level if they are close.")}
        4. Call find_access kind=role for this role to see who holds it (directly or via parent roles).
        5. Report: purpose fit, over-broad duties, sensitive objects, SoD exposure, license tier and whether it is justified, and specific design changes.
        """;
}
