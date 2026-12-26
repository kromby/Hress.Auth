using Ez.Hress.Auth.Entities;
using Microsoft.Extensions.Logging;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;

namespace Ez.Hress.Auth.UseCases;

/// <summary>OAuth 2.0 authorization code flow with PKCE for public clients (RFC 6749 §4.1, RFC 7636).</summary>
public class OAuthInteractor
{
    private const string _class = nameof(OAuthInteractor);
    public static readonly TimeSpan CodeLifetime = TimeSpan.FromSeconds(60);

    private readonly OAuthClientRegistry _clients;
    private readonly IAuthorizationCodeDataAccess _dataAccess;
    private readonly ITokenIssuer _tokenIssuer;
    private readonly UserLoginInteractor _userLogins;
    private readonly TimeProvider _time;
    private readonly ILogger<OAuthInteractor> _log;

    public OAuthInteractor(OAuthClientRegistry clients, IAuthorizationCodeDataAccess dataAccess, ITokenIssuer tokenIssuer, UserLoginInteractor userLogins, TimeProvider time, ILogger<OAuthInteractor> log)
    {
        _clients = clients;
        _dataAccess = dataAccess;
        _tokenIssuer = tokenIssuer;
        _userLogins = userLogins;
        _time = time;
        _log = log;
    }

    /// <summary>Checks an authorization request and, when the user is logged in, issues a one-use code for the client.</summary>
    /// <param name="login">The login from the session, or null when there is no valid session.</param>
    public async Task<AuthorizeResult> AuthorizeAsync(AuthorizeRequest request, UserLogin? login)
    {
        // Client and redirect URI first: until both are known to be registered, nothing may be sent to the redirect URI.
        var client = _clients.Find(request.ClientID);
        if (client == null || request.RedirectUri == null || !client.RedirectUris.Contains(request.RedirectUri))
        {
            _log.LogWarning("[{Class}.{Method}] Refused. Known client: {KnownClient}, redirect URI is not registered for it.", _class, nameof(AuthorizeAsync), client?.ClientID);
            return new AuthorizeResult(AuthorizeOutcome.Refused);
        }

        var error = FindError(request);
        if (error != null)
        {
            _log.LogWarning("[{Class}.{Method}] Client '{ClientID}' sent a request with error '{Error}'.", _class, nameof(AuthorizeAsync), client.ClientID, error);
            return RedirectTo(request, "error", error);
        }

        if (login == null)
            return new AuthorizeResult(AuthorizeOutcome.LoginRequired);

        var code = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        await _dataAccess.SaveAuthorizationCode(Hash(code),
            new AuthorizationCode(client.ClientID, request.RedirectUri, request.CodeChallenge!, login.UserID, _time.GetUtcNow().Add(CodeLifetime), login.Stamp));

        _log.LogInformation("[{Class}.{Method}] Code issued to client '{ClientID}' for user {UserID}.", _class, nameof(AuthorizeAsync), client.ClientID, login.UserID);
        return RedirectTo(request, "code", code);
    }

    /// <summary>True when an app has registered the address as a place to send users back to after log out or change password.</summary>
    public bool CanReturnTo(string? clientID, string? uri)
    {
        var client = _clients.Find(clientID);
        return client != null && uri != null && (client.PostLogoutRedirectUris.Contains(uri) || client.ReturnUris.Contains(uri));
    }

    /// <summary>Exchanges a one-use code for an access token, or throws <see cref="OAuthException"/>.</summary>
    public async Task<AccessToken> RedeemCodeAsync(TokenRequest request)
    {
        if (string.IsNullOrEmpty(request.GrantType))
            throw new OAuthException(OAuthException.InvalidRequest, "grant_type is missing.");

        if (request.GrantType != "authorization_code")
            throw new OAuthException(OAuthException.UnsupportedGrantType, "grant_type is not supported.");

        if (string.IsNullOrEmpty(request.Code) || string.IsNullOrEmpty(request.RedirectUri) || string.IsNullOrEmpty(request.ClientID) || !IsValidVerifier(request.CodeVerifier))
            throw new OAuthException(OAuthException.InvalidRequest, "A parameter is missing or malformed.");

        var client = _clients.Find(request.ClientID)
            ?? throw new OAuthException(OAuthException.InvalidClient, "Unknown client.");

        // The code is used up before it is checked, so a stolen code can't be tried more than once.
        var issued = await _dataAccess.TakeAuthorizationCode(Hash(request.Code))
            ?? throw new OAuthException(OAuthException.InvalidGrant, "Code is unknown or already used.");

        if (issued.Expires <= _time.GetUtcNow())
            throw new OAuthException(OAuthException.InvalidGrant, "Code has expired.");

        if (issued.ClientID != client.ClientID)
            throw new OAuthException(OAuthException.InvalidGrant, "Code was issued to another client.");

        if (issued.RedirectUri != request.RedirectUri)
            throw new OAuthException(OAuthException.InvalidGrant, "Redirect URI doesn't match the authorization request.");

        if (!MatchesChallenge(request.CodeVerifier!, issued.CodeChallenge))
            throw new OAuthException(OAuthException.InvalidGrant, "PKCE verifier doesn't match the challenge.");

        var login = await _userLogins.CheckAsync(new UserLogin(issued.UserID, issued.Stamp))
            ?? throw new OAuthException(OAuthException.InvalidGrant, "The login has been ended.");

        _log.LogInformation("[{Class}.{Method}] Token issued to client '{ClientID}' for user {UserID}.", _class, nameof(RedeemCodeAsync), client.ClientID, issued.UserID);
        return _tokenIssuer.CreateAccessToken(login);
    }

    private static string? FindError(AuthorizeRequest request)
    {
        if (string.IsNullOrEmpty(request.ResponseType))
            return OAuthException.InvalidRequest;

        if (request.ResponseType != "code")
            return OAuthException.UnsupportedResponseType;

        // "plain" is refused, also when it's implied by leaving code_challenge_method out.
        if (string.IsNullOrEmpty(request.State) || request.CodeChallengeMethod != "S256" || !IsValidChallenge(request.CodeChallenge))
            return OAuthException.InvalidRequest;

        return null;
    }

    private static AuthorizeResult RedirectTo(AuthorizeRequest request, string name, string value)
    {
        var uri = request.RedirectUri!;
        var location = new StringBuilder(uri)
            .Append(uri.Contains('?') ? '&' : '?')
            .Append(name).Append('=').Append(Uri.EscapeDataString(value));

        if (!string.IsNullOrEmpty(request.State))
            location.Append("&state=").Append(Uri.EscapeDataString(request.State));

        return new AuthorizeResult(AuthorizeOutcome.Redirect, location.ToString());
    }

    private static string Hash(string code) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(code)));

    /// <summary>BASE64URL(SHA256(verifier)): always 43 characters.</summary>
    private static bool IsValidChallenge(string? challenge) =>
        challenge?.Length == 43 && challenge.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');

    /// <summary>RFC 7636 §4.1: 43 to 128 unreserved characters.</summary>
    private static bool IsValidVerifier(string? verifier) =>
        verifier?.Length is >= 43 and <= 128 && verifier.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '.' or '_' or '~');

    private static bool MatchesChallenge(string verifier, string challenge) =>
        CryptographicOperations.FixedTimeEquals(
            Encoding.ASCII.GetBytes(Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)))),
            Encoding.ASCII.GetBytes(challenge));
}
