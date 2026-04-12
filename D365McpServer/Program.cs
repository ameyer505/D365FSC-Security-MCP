using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using D365McpServer.Models;
using D365McpServer.Services;

var builder = Host.CreateApplicationBuilder(args);

builder.Configuration
    .SetBasePath(AppContext.BaseDirectory)
    .AddJsonFile("appsettings.json", optional: false, reloadOnChange: false);

var d365Config = builder.Configuration.GetSection("D365").Get<D365Config>()
    ?? throw new InvalidOperationException("D365 configuration section is missing from appsettings.json");

// Log to stderr only - stdout is reserved for MCP protocol messages
builder.Logging.ClearProviders();
builder.Logging.AddConsole(options =>
{
    options.LogToStandardErrorThreshold = LogLevel.Trace;
});
builder.Logging.SetMinimumLevel(LogLevel.Warning);

builder.Services.AddSingleton(d365Config);
builder.Services.AddHttpClient<D365ODataService>();
builder.Services.AddScoped<D365ODataService>();

builder.Services
    .AddMcpServer()
    .WithStdioServerTransport()
    .WithToolsFromAssembly();

var app = builder.Build();
await app.RunAsync();
