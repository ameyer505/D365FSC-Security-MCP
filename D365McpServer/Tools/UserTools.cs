using System.ComponentModel;
using D365McpServer.Security;
using ModelContextProtocol.Server;

namespace D365McpServer.Tools;

public sealed record UserSearchResult(int TotalMatches, int Returned, IReadOnlyList<UserInfo> Users);

[McpServerToolType]
public sealed class UserTools(SecurityDataService data, SecurityAnalysisService analysis)
{
    [McpServerTool(Name = "search_users", Title = "Search D365 users",
        ReadOnly = true, Idempotent = true, Destructive = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Searches D365 F&SC user accounts (SystemUserEntity). Matches the search text against UserId, display name, " +
                 "email and alias. Use this to find the exact UserId before calling user-specific tools.")]
    public Task<UserSearchResult> SearchUsers(
        [Description("Optional text to match (partial, case-insensitive). Omit to list users.")] string? search = null,
        [Description("Only return enabled users. Default true.")] bool enabledOnly = true,
        [Description("Maximum users to return (1-1000). Default 100.")] int top = 100,
        CancellationToken cancellationToken = default) =>
        ToolGuard.RunAsync(async () =>
        {
            var users = await data.GetUsersAsync(cancellationToken);
            var matches = users
                .Where(u => !enabledOnly || u.Enabled)
                .Where(u => string.IsNullOrWhiteSpace(search) ||
                            u.UserId.Contains(search, StringComparison.OrdinalIgnoreCase) ||
                            u.UserName.Contains(search, StringComparison.OrdinalIgnoreCase) ||
                            u.Email.Contains(search, StringComparison.OrdinalIgnoreCase) ||
                            u.Alias.Contains(search, StringComparison.OrdinalIgnoreCase))
                .OrderBy(u => u.UserName, StringComparer.OrdinalIgnoreCase)
                .ToList();
            var page = matches.Take(ToolGuard.Clamp(top, 1, 1000)).ToList();
            return new UserSearchResult(matches.Count, page.Count, page);
        });

    [McpServerTool(Name = "get_user_access_profile", Title = "User access profile",
        ReadOnly = true, Idempotent = true, Destructive = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("One-call access review for a single user: account details, direct role assignments, effective roles " +
                 "(including nested sub-roles), highest role-declared license, System administrator flag, effective duty count, " +
                 "SoD rule violations evaluated against this environment's own SoD rules, and any logged SoD conflicts. " +
                 "Start here for any 'what can this user do / is this user risky' question.")]
    public Task<UserAccessProfile> GetUserAccessProfile(
        [Description("UserId (preferred), alias/email, or display name.")] string user,
        [Description("Include the full list of effective duties. Default false (counts only) to save tokens.")] bool includeDuties = false,
        CancellationToken cancellationToken = default) =>
        ToolGuard.RunAsync(() => analysis.GetUserAccessProfileAsync(user, includeDuties, cancellationToken));
}
