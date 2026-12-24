namespace Ez.Hress.Auth.Entities;

/// <summary>Parameters of an OAuth 2.0 access token request (RFC 6749 §4.1.3, RFC 7636 §4.5).</summary>
public record TokenRequest(string? GrantType, string? Code, string? RedirectUri, string? ClientID, string? CodeVerifier)
{
    /// <summary>Keeps the code and verifier out of logs.</summary>
    public override string ToString() => $"{nameof(TokenRequest)} {{ ClientID = {ClientID} }}";
}
