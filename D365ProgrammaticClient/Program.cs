using System.Text.Json;
using System.Text.Json.Nodes;
using Anthropic.SDK;
using Anthropic.SDK.Common;
using Anthropic.SDK.Messaging;
using Microsoft.Extensions.Configuration;
using ModelContextProtocol.Client;

// ---------------------------------------------------------------------------
// D365 F&SC Programmatic Tool Calling Client
//
// Key efficiency pattern:
//   1. Connect to MCP server and discover tools ONCE
//   2. Pre-fetch the role catalog ONCE (shared across all user analyses)
//   3. Batch-analyze N users - each call only needs get_user_access_profile
//   4. Run a cross-user summary with zero additional D365 calls
// ---------------------------------------------------------------------------

var config = new ConfigurationBuilder()
    .SetBasePath(AppContext.BaseDirectory)
    .AddJsonFile("appsettings.json", optional: false)
    .Build();

var anthropicApiKey = config["Anthropic:ApiKey"]!;
var model            = config["Anthropic:Model"] ?? "claude-sonnet-5-5";
var mcpExePath       = config["McpServer:ExecutablePath"]!;

Console.WriteLine("=== D365 Security Role Analyzer - Programmatic Tool Calling ===\n");

// ---------------------------------------------------------------------------
// Step 1: Connect to the MCP server via stdio
// ---------------------------------------------------------------------------
Console.WriteLine("[1] Connecting to D365 MCP Server...");

var mcpClient = await McpClient.CreateAsync(
    new StdioClientTransport(new StdioClientTransportOptions
    {
        Name    = "D365McpServer",
        Command = mcpExePath
    }));

// ---------------------------------------------------------------------------
// Step 2: Discover tools ONCE - reused across every Anthropic API call
// McpClientTool.ProtocolTool carries Name, Description, and InputSchema
// ---------------------------------------------------------------------------
Console.WriteLine("[2] Discovering MCP tools...");

IList<McpClientTool> mcpTools = await mcpClient.ListToolsAsync();
Console.WriteLine($"    Found {mcpTools.Count} tools: {string.Join(", ", mcpTools.Select(t => t.Name))}\n");

// ---------------------------------------------------------------------------
// Step 3: Pre-fetch role catalog ONCE
// Token win: every per-user call gets the catalog as context, not as a tool call
// ---------------------------------------------------------------------------
Console.WriteLine("[3] Pre-fetching security role catalog...");

// Only roles that are actually assigned - keeps the shared context small.
var rolesResult = await mcpClient.CallToolAsync(
    "list_security_roles",
    new Dictionary<string, object?> { ["assignedOnly"] = true });

// MCP SDK 2.x: tools return structured content, and the same JSON is also sent as a TextContentBlock.
// Fully-qualified to avoid ambiguity with Anthropic.SDK.Messaging.TextContent.
var rolesJson = rolesResult.Content
    .OfType<ModelContextProtocol.Protocol.TextContentBlock>()
    .FirstOrDefault()?.Text ?? "{}";

Console.WriteLine($"    Role catalog loaded ({rolesJson.Length:N0} bytes)\n");

// ---------------------------------------------------------------------------
// Step 4: Define users to batch-analyze
// ---------------------------------------------------------------------------
var usersToAnalyze = new[]
{
    "jsmith@contoso.com",
    "agarcia@contoso.com",
    "bwilliams@contoso.com",
    "rthompson@contoso.com",
    "kpatel@contoso.com"
};

// ---------------------------------------------------------------------------
// Step 5: Convert MCP tools -> Anthropic.SDK Common.Tool
//
// Key points:
// - MessageParameters.Tools expects IList<Common.Tool> (Anthropic.SDK.Common)
// - McpClientTool.ProtocolTool.InputSchema is the raw JsonElement from MCP
// - Function (a Common.Tool subtype) accepts (name, description, JsonNode schema)
// - Only register the tools Claude needs for this batch (fewer = fewer tokens)
// ---------------------------------------------------------------------------
var anthropicClient = new AnthropicClient(anthropicApiKey);

var anthropicTools = mcpTools
    .Where(t => t.Name is "get_user_access_profile" or "get_role_details")
    .Select(t =>
    {
        var schemaNode = JsonNode.Parse(t.ProtocolTool.InputSchema.GetRawText())
                         ?? new JsonObject();
        return (Anthropic.SDK.Common.Tool) new Function(t.Name, t.Description ?? string.Empty, schemaNode);
    })
    .ToList();

Console.WriteLine($"[5] Registered {anthropicTools.Count} tools for batch analysis\n");
Console.WriteLine(new string('-', 60));

// ---------------------------------------------------------------------------
// Step 6: Batch analyze each user
// ---------------------------------------------------------------------------
var analysisResults = new List<UserAnalysisResult>();

foreach (var userId in usersToAnalyze)
{
    Console.WriteLine($"\nAnalyzing: {userId}");
    var result = await AnalyzeUserAsync(
        anthropicClient, mcpClient, anthropicTools, rolesJson, userId, model);
    analysisResults.Add(result);
    Console.WriteLine($"  Done. Tokens used: {result.TokensUsed:N0}");
}

// ---------------------------------------------------------------------------
// Step 7: Cross-user summary — pure Claude reasoning, no more D365 calls
// ---------------------------------------------------------------------------
Console.WriteLine(new string('-', 60));
Console.WriteLine("\n[7] Generating cross-user security summary...");

var summaryResponse = await anthropicClient.Messages.GetClaudeMessageAsync(
    new MessageParameters
    {
        Model     = model,
        MaxTokens = 1500,
        Messages  = new List<Message>
        {
            new Message(RoleType.User, $"""
                You have analyzed D365 security role assignments for {usersToAnalyze.Length} users.
                Here are the individual results:

                {JsonSerializer.Serialize(
                    analysisResults.Select(r => new { r.UserId, r.Analysis }),
                    new JsonSerializerOptions { WriteIndented = true })}

                Provide a concise security summary covering:
                1. Users with potentially excessive privileges (e.g. System Administrator)
                2. Segregation of Duties (SoD) conflicts across users
                3. Overall risk posture of this user group
                4. Top 3 recommended remediation actions
                """)
        }
    });

var summary = summaryResponse.Content.OfType<TextContent>().FirstOrDefault()?.Text
              ?? string.Empty;

Console.WriteLine("\n=== Security Analysis Summary ===");
Console.WriteLine(summary);

// Write full results to JSON
var outputPath = Path.Combine(AppContext.BaseDirectory, "analysis-results.json");
await File.WriteAllTextAsync(outputPath, JsonSerializer.Serialize(new
{
    analyzedAt         = DateTime.UtcNow,
    userCount          = analysisResults.Count,
    totalTokensUsed    = analysisResults.Sum(r => r.TokensUsed),
    summary,
    individualAnalyses = analysisResults
}, new JsonSerializerOptions { WriteIndented = true }));

Console.WriteLine($"\n[Done] Results written to: {outputPath}");
await mcpClient.DisposeAsync();

// ---------------------------------------------------------------------------
// Single-user analysis via the agentic tool-calling loop
// ---------------------------------------------------------------------------
static async Task<UserAnalysisResult> AnalyzeUserAsync(
    AnthropicClient   client,
    McpClient         mcpClient,
    List<Anthropic.SDK.Common.Tool> tools,
    string            rolesJson,
    string            userId,
    string            model)
{
    // Message(RoleType, string) constructor correctly sets Content as List<ContentBase>
    var messages = new List<Message>
    {
        new Message(RoleType.User, $"""
            Analyze D365 security role assignments for user: {userId}

            Security role catalog for this environment (for reference — do not call list_security_roles):
            {rolesJson}

            Steps:
            1. Call get_user_access_profile to retrieve effective roles, license tier, and SoD violations
            2. Identify any overly permissive or unusual roles (use get_role_details only if needed)
            3. Explain any SoD violations the profile reports (they are evaluated against the environment's own rules)
            4. Give a brief risk assessment: Low / Medium / High with justification

            Be concise — this is one analysis in a batch.
            """)
    };

    int totalTokens = 0;

    while (true)
    {
        var response = await client.Messages.GetClaudeMessageAsync(
            new MessageParameters
            {
                Model     = model,
                MaxTokens = 800,
                Tools     = tools,
                Messages  = messages
            });

        totalTokens += (response.Usage?.InputTokens ?? 0)
                     + (response.Usage?.OutputTokens ?? 0);

        if (response.StopReason == "end_turn")
        {
            var analysis = response.Content.OfType<TextContent>()
                               .FirstOrDefault()?.Text ?? string.Empty;
            return new UserAnalysisResult(userId, analysis, totalTokens);
        }

        // Append Claude's full assistant message (preserves ToolUseContent blocks)
        messages.Add(response.Message);

        // Execute each tool call Claude requested
        var toolResults = new List<ContentBase>();

        foreach (var toolUse in response.Content.OfType<ToolUseContent>())
        {
            Console.WriteLine($"  → {toolUse.Name}({toolUse.Input?.ToJsonString()})");

            var args = toolUse.Input is not null
                ? JsonSerializer.Deserialize<Dictionary<string, object?>>(
                      toolUse.Input.ToJsonString()) ?? new Dictionary<string, object?>()
                : new Dictionary<string, object?>();

            var mcpResult = await mcpClient.CallToolAsync(toolUse.Name, args);

            // TextContentBlock is the derived type for text in MCP SDK 2.x
            var resultText = mcpResult.Content
                .OfType<ModelContextProtocol.Protocol.TextContentBlock>()
                .FirstOrDefault()?.Text ?? "{}";

            toolResults.Add(new ToolResultContent
            {
                ToolUseId = toolUse.Id,
                Content   = new List<ContentBase> { new TextContent { Text = resultText } }
            });
        }

        // Return tool results to Claude to continue the agentic loop
        messages.Add(new Message
        {
            Role    = RoleType.User,
            Content = toolResults
        });
    }
}

record UserAnalysisResult(string UserId, string Analysis, int TokensUsed);
