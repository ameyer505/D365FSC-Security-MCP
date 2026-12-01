using Azure.Core;
using Azure.Identity;
using D365McpServer.Configuration;

namespace D365McpServer.Auth;

/// <summary>
/// Wraps an Azure.Identity <see cref="TokenCredential"/> and caches the D365 access token until shortly before it expires.
/// One instance per process (singleton) so the token is shared across every tool call.
/// </summary>
public sealed class D365TokenProvider
{
    private static readonly TimeSpan RefreshSkew = TimeSpan.FromMinutes(5);

    private readonly TokenCredential _credential;
    private readonly TokenRequestContext _context;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private AccessToken _cached;

    public D365TokenProvider(D365Options options)
    {
        _credential = CreateCredential(options);
        _context = new TokenRequestContext([options.Scope]);
        AuthMode = options.AuthMode;
    }

    public D365AuthMode AuthMode { get; }

    public async Task<string> GetTokenAsync(CancellationToken cancellationToken)
    {
        if (IsFresh(_cached)) return _cached.Token;

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (!IsFresh(_cached))
                _cached = await _credential.GetTokenAsync(_context, cancellationToken).ConfigureAwait(false);
            return _cached.Token;
        }
        finally
        {
            _gate.Release();
        }
    }

    private static bool IsFresh(AccessToken token) =>
        !string.IsNullOrEmpty(token.Token) && token.ExpiresOn - RefreshSkew > DateTimeOffset.UtcNow;

    private static TokenCredential CreateCredential(D365Options o) => o.AuthMode switch
    {
        D365AuthMode.ClientSecret => new ClientSecretCredential(o.TenantId, o.ClientId, o.ClientSecret),
        D365AuthMode.Certificate => new ClientCertificateCredential(
            o.TenantId, o.ClientId, o.CertificatePath,
            new ClientCertificateCredentialOptions()),
        D365AuthMode.AzureCli => new AzureCliCredential(),
        // Blank ClientId = system-assigned identity; otherwise the user-assigned identity's client id.
        D365AuthMode.ManagedIdentity => new ManagedIdentityCredential(
            string.IsNullOrWhiteSpace(o.ClientId)
                ? ManagedIdentityId.SystemAssigned
                : ManagedIdentityId.FromUserAssignedClientId(o.ClientId)),
        D365AuthMode.Default => new DefaultAzureCredential(),
        _ => throw new InvalidOperationException($"Unsupported auth mode {o.AuthMode}")
    };
}
