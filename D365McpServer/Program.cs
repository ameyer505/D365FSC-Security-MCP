using D365McpServer.Auth;
using D365McpServer.Configuration;
using D365McpServer.OData;
using D365McpServer.Security;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Logging;
using ModelContextProtocol;
using ModelContextProtocol.Protocol;

// ContentRoot = the exe folder, so appsettings.json is found no matter which working directory the MCP client launches us from.
var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings
{
    Args = args,
    ContentRootPath = AppContext.BaseDirectory,
});

// Config precedence (later wins): appsettings.json -> user-secrets -> environment variables (D365__ClientSecret) -> command line.
builder.Configuration.AddUserSecrets(typeof(Program).Assembly, optional: true);
builder.Configuration.AddEnvironmentVariables();
builder.Configuration.AddCommandLine(args);

var d365 = builder.Configuration.GetSection(D365Options.SectionName).Get<D365Options>() ?? new D365Options();
d365.Validate();

// stdout belongs to the MCP JSON-RPC stream. Every log line must go to stderr (Claude Desktop captures it in its MCP logs).
builder.Logging.ClearProviders();
builder.Logging.AddConsole(o => o.LogToStandardErrorThreshold = LogLevel.Trace);
builder.Logging.SetMinimumLevel(LogLevel.Warning); // appsettings.json "Logging" section can raise/lower this
builder.Services.Configure<ConsoleLifetimeOptions>(o => o.SuppressStatusMessages = true);

builder.Services.AddSingleton(d365);
builder.Services.AddSingleton<D365TokenProvider>();
builder.Services.AddTransient<ThrottlingRetryHandler>();
builder.Services.AddSingleton<ODataClient>();
builder.Services.AddSingleton<EntitySetResolver>();
builder.Services.AddSingleton<SecurityDataService>();
builder.Services.AddSingleton<SecurityAnalysisService>();

// The SDK's default serializer omits null properties, but generated output schemas list every record property as
// required. Emitting explicit nulls keeps structured tool results valid against their declared outputSchema.
var toolJson = new JsonSerializerOptions(McpJsonUtilities.DefaultOptions)
{
    DefaultIgnoreCondition = JsonIgnoreCondition.Never
};

builder.Services
    .AddMcpServer(options =>
    {
        options.ServerInfo = new Implementation
        {
            Name = "d365fsc-security",
            Title = "D365 F&SC Security",
            Version = typeof(Program).Assembly.GetName().Version?.ToString(3) ?? "2.0.0",
        };
        options.ServerInstructions = """
            Read-only access to Dynamics 365 Finance & Supply Chain security data via native data entities.
            Workflow tips:
            - Resolve people with search_users and roles with list_security_roles before drilling in; tools also accept names.
            - For a single user start with get_user_access_profile; for 'who can do X' use find_access.
            - SoD: evaluate_sod checks live assignments against the environment's own SoD rules; list_sod_conflicts shows only what D365 logged.
            - Privileges/permissions are large: always scope get_role_permissions by role and, ideally, resourceType or resourceName.
            - System administrator (-SYSADMIN-) implicitly has all access and has no duty/privilege rows.
            - License types are role-declared; treat license findings as design guidance, not entitlement.
            - If data looks stale after changes in D365, call get_server_status with clearCache=true.
            """;
    })
    .WithStdioServerTransport()
    .WithToolsFromAssembly(serializerOptions: toolJson)
    .WithPromptsFromAssembly(serializerOptions: toolJson)
    .WithResourcesFromAssembly();

await builder.Build().RunAsync();
