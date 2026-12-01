namespace D365McpServer.Configuration;

/// <summary>How the server authenticates to Microsoft Entra ID for the D365 OData endpoint.</summary>
public enum D365AuthMode
{
    /// <summary>App registration + client secret (secret should come from user-secrets or an env var, not appsettings.json).</summary>
    ClientSecret,
    /// <summary>App registration + certificate (.pfx path). Preferred over secrets for anything long-lived.</summary>
    Certificate,
    /// <summary>Uses the signed-in Azure CLI identity (`az login`). Handy for local dev; runs as *you*, so D365 security applies to you.</summary>
    AzureCli,
    /// <summary>Managed identity (system- or user-assigned via ClientId) when hosted in Azure.</summary>
    ManagedIdentity,
    /// <summary>DefaultAzureCredential chain (env vars, workload identity, managed identity, VS, Azure CLI...).</summary>
    Default
}

/// <summary>Bound from the "D365" configuration section (appsettings.json, user-secrets, or D365__* environment variables).</summary>
public sealed class D365Options
{
    public const string SectionName = "D365";

    public string ResourceUrl { get; set; } = string.Empty;
    public string TenantId { get; set; } = string.Empty;
    public string ClientId { get; set; } = string.Empty;

    public D365AuthMode AuthMode { get; set; } = D365AuthMode.ClientSecret;
    public string? ClientSecret { get; set; }
    public string? CertificatePath { get; set; }
    public string? CertificatePassword { get; set; }

    /// <summary>How long the small, slow-changing datasets (roles, users, assignments, duties, SoD) are cached in memory.</summary>
    public int CacheMinutes { get; set; } = 15;

    /// <summary>Rows requested per OData page (sent as Prefer: odata.maxpagesize). D365 caps server-driven paging at 10,000.</summary>
    public int PageSize { get; set; } = 5000;

    /// <summary>Hard ceiling on rows pulled for a single query, across pages. Protects the model's context and the AOS.</summary>
    public int MaxRowsPerQuery { get; set; } = 50000;

    public int RequestTimeoutSeconds { get; set; } = 120;
    public int MaxRetries { get; set; } = 4;

    /// <summary>
    /// Optional explicit OData entity set names. Leave blank to auto-discover from the service document
    /// (GET /data). Set these if discovery picks the wrong set in a customized environment.
    /// </summary>
    public Dictionary<string, string?> EntitySets { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    public Uri BaseUri => new(ResourceUrl.TrimEnd('/') + "/");
    public Uri DataUri => new(BaseUri, "data/");
    public string Scope => ResourceUrl.TrimEnd('/') + "/.default";

    public void Validate()
    {
        var problems = new List<string>();

        if (!Uri.TryCreate(ResourceUrl, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps)
            problems.Add("D365:ResourceUrl must be an absolute https:// URL to your F&SC environment.");
        else if (uri.Host.StartsWith("YOUR_", StringComparison.OrdinalIgnoreCase))
            problems.Add("D365:ResourceUrl still contains the placeholder value.");

        bool needsApp = AuthMode is D365AuthMode.ClientSecret or D365AuthMode.Certificate;
        if (needsApp && (string.IsNullOrWhiteSpace(TenantId) || TenantId.StartsWith("YOUR_", StringComparison.OrdinalIgnoreCase)))
            problems.Add("D365:TenantId is required for ClientSecret/Certificate auth.");
        if (needsApp && (string.IsNullOrWhiteSpace(ClientId) || ClientId.StartsWith("YOUR_", StringComparison.OrdinalIgnoreCase)))
            problems.Add("D365:ClientId is required for ClientSecret/Certificate auth.");
        if (AuthMode == D365AuthMode.ClientSecret && string.IsNullOrWhiteSpace(ClientSecret))
            problems.Add("D365:ClientSecret is empty. Set it with `dotnet user-secrets set \"D365:ClientSecret\" \"...\"` or the D365__ClientSecret environment variable.");
        if (AuthMode == D365AuthMode.Certificate && string.IsNullOrWhiteSpace(CertificatePath))
            problems.Add("D365:CertificatePath is required for Certificate auth.");

        if (PageSize is < 1 or > 10000) problems.Add("D365:PageSize must be between 1 and 10000.");
        if (MaxRowsPerQuery < 1) problems.Add("D365:MaxRowsPerQuery must be positive.");

        if (problems.Count > 0)
            throw new InvalidOperationException("Invalid D365 configuration:" + Environment.NewLine + " - " +
                                                string.Join(Environment.NewLine + " - ", problems));
    }
}
