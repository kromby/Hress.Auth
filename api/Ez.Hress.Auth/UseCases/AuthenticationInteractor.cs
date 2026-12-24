using Ez.Hress.Auth.Entities;
using Microsoft.Extensions.Logging;

namespace Ez.Hress.Auth.UseCases;

public class AuthenticationInteractor
{
    private const string _class = nameof(AuthenticationInteractor);

    private readonly AuthenticationInfo _authenticationInfo;
    private readonly IAuthenticationDataAccess _dataAccess;
    private readonly ITokenIssuer _tokenIssuer;
    private readonly ILogger<AuthenticationInteractor> _log;

    public AuthenticationInteractor(AuthenticationInfo authenticationInfo, IAuthenticationDataAccess dataAccess, ITokenIssuer tokenIssuer, ILogger<AuthenticationInteractor> log)
    {
        ArgumentNullException.ThrowIfNull(authenticationInfo);
        authenticationInfo.Validate();

        _authenticationInfo = authenticationInfo;
        _dataAccess = dataAccess;
        _tokenIssuer = tokenIssuer;
        _log = log;
    }

    /// <summary>Checks username and password. Returns the user id, or throws <see cref="UnauthorizedAccessException"/>.</summary>
    public async Task<int> VerifyPasswordAsync(string username, string password, string ipAddress)
    {
        if (string.IsNullOrWhiteSpace(username))
            throw new ArgumentNullException(nameof(username));

        if (string.IsNullOrWhiteSpace(password))
            throw new ArgumentNullException(nameof(password));

        var user = await _dataAccess.GetUserByUsername(username);
        var hashed = PasswordHasher.Hash(password, _authenticationInfo.Salt);

        if (user == null || user.UserID <= 0 || !PasswordHasher.Matches(hashed, user.PasswordHash))
        {
            // The typed username is not logged: people sometimes type their password in that field.
            _log.LogWarning("[{Class}.{Method}] Login failed. Matched user: {UserID}", _class, nameof(VerifyPasswordAsync), user?.UserID);
            throw new UnauthorizedAccessException();
        }

        await _dataAccess.SaveLoginInformation(user.UserID, ipAddress);
        return user.UserID;
    }

    /// <summary>Legacy: exchanges a one-use magic code (old site → SPA hand-over) for an access token.</summary>
    public async Task<string> LoginWithMagicCodeAsync(string code, string ipAddress)
    {
        if (string.IsNullOrWhiteSpace(code))
            throw new ArgumentNullException(nameof(code));

        var userID = await _dataAccess.RedeemMagicCode(code);
        if (userID <= 0)
        {
            _log.LogWarning("[{Class}.{Method}] Magic code is not valid.", _class, nameof(LoginWithMagicCodeAsync));
            throw new UnauthorizedAccessException();
        }

        await _dataAccess.SaveLoginInformation(userID, ipAddress);
        return _tokenIssuer.CreateAccessToken(userID).Value;
    }
}
