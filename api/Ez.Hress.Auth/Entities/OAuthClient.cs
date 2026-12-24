namespace Ez.Hress.Auth.Entities;

/// <summary>An app that may log users in through the auth service. All apps are public clients (no secret), so PKCE is required.</summary>
public class OAuthClient
{
    public OAuthClient(string clientID, string name, IEnumerable<string> redirectUris, IEnumerable<string> postLogoutRedirectUris, IEnumerable<string>? returnUris = null)
    {
        ClientID = clientID;
        Name = name;
        RedirectUris = redirectUris.ToHashSet(StringComparer.Ordinal);
        PostLogoutRedirectUris = postLogoutRedirectUris.ToHashSet(StringComparer.Ordinal);
        ReturnUris = (returnUris ?? []).ToHashSet(StringComparer.Ordinal);
    }

    public string ClientID { get; }
    public string Name { get; }

    /// <summary>Compared exactly, character by character. No wildcards or prefixes.</summary>
    public IReadOnlySet<string> RedirectUris { get; }
    public IReadOnlySet<string> PostLogoutRedirectUris { get; }

    /// <summary>Where the change-password page may send the user back to.</summary>
    public IReadOnlySet<string> ReturnUris { get; }

    public void Validate()
    {
        if (string.IsNullOrWhiteSpace(ClientID))
            throw new ArgumentException("An OAuth client has no client_id.");

        if (string.IsNullOrWhiteSpace(Name))
            throw new ArgumentException($"OAuth client '{ClientID}' has no name.");

        if (RedirectUris.Count == 0)
            throw new ArgumentException($"OAuth client '{ClientID}' has no redirect URI.");

        foreach (var uri in RedirectUris.Concat(PostLogoutRedirectUris).Concat(ReturnUris))
        {
            if (!IsSafeRedirectUri(uri))
                throw new ArgumentException($"OAuth client '{ClientID}' has an invalid redirect URI: '{uri}'. Use https (or http on localhost) and no fragment or spaces.");
        }
    }

    private static bool IsSafeRedirectUri(string value) =>
        Uri.TryCreate(value, UriKind.Absolute, out var uri)
        && (uri.Scheme == Uri.UriSchemeHttps || (uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback))
        && !value.Contains('#')
        // Uri accepts and trims these, but redirect URIs are compared exactly, so they would never match.
        && !value.Any(c => char.IsWhiteSpace(c) || char.IsControl(c))
        && string.IsNullOrEmpty(uri.UserInfo);
}
