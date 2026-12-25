using Ez.Hress.Auth.Entities;
using Microsoft.Extensions.Logging;
using System.Security.Cryptography;

namespace Ez.Hress.Auth.UseCases;

public class AuthenticationInteractor
{
    private const string _class = nameof(AuthenticationInteractor);

    /// <summary>Same minimum as Hress.Org's change-password page had.</summary>
    public const int MinimumPasswordLength = 8;
    public static readonly TimeSpan MagicCodeLifetime = TimeSpan.FromSeconds(60);

    private readonly AuthenticationInfo _authenticationInfo;
    private readonly IAuthenticationDataAccess _dataAccess;
    private readonly IPasswordResetDataAccess _resetDataAccess;
    private readonly ITokenIssuer _tokenIssuer;
    private readonly PasswordAttemptsInteractor _passwordAttempts;
    private readonly ILogger<AuthenticationInteractor> _log;

    public AuthenticationInteractor(AuthenticationInfo authenticationInfo, IAuthenticationDataAccess dataAccess, IPasswordResetDataAccess resetDataAccess, ITokenIssuer tokenIssuer, PasswordAttemptsInteractor passwordAttempts, ILogger<AuthenticationInteractor> log)
    {
        ArgumentNullException.ThrowIfNull(authenticationInfo);
        authenticationInfo.Validate();

        _authenticationInfo = authenticationInfo;
        _dataAccess = dataAccess;
        _resetDataAccess = resetDataAccess;
        _tokenIssuer = tokenIssuer;
        _passwordAttempts = passwordAttempts;
        _log = log;
    }

    /// <summary>
    /// Checks username and password. Returns the user id, or throws <see cref="UnauthorizedAccessException"/>.
    /// After too many attempts it throws <see cref="TooManyAttemptsException"/>, whether or not the password is correct.
    /// </summary>
    public async Task<int> VerifyPasswordAsync(string username, string password, string ipAddress)
    {
        if (string.IsNullOrWhiteSpace(username))
            throw new ArgumentNullException(nameof(username));

        if (string.IsNullOrWhiteSpace(password))
            throw new ArgumentNullException(nameof(password));

        // Counted before the user is looked up, so the limit can't depend on whether the user exists.
        var attemptsKey = await _passwordAttempts.CountLoginAsync(username);
        var user = await _dataAccess.GetUserByUsername(username);
        if (user != null && !UsernameNormalizer.AreSame(user.Username, username))
            user = null;

        var hashed = PasswordHasher.Hash(password, _authenticationInfo.Salt);

        if (user == null || user.UserID <= 0 || !PasswordHasher.Matches(hashed, user.PasswordHash))
        {
            // The typed username is not logged: people sometimes type their password in that field.
            _log.LogWarning("[{Class}.{Method}] Login failed. Matched user: {UserID}", _class, nameof(VerifyPasswordAsync), user?.UserID);
            throw new UnauthorizedAccessException();
        }

        await _passwordAttempts.ResetAsync(attemptsKey);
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

    /// <summary>
    /// Legacy: creates a magic code for the SPA → old site hand-over, valid for 60 seconds. The old site reads it from
    /// the database and does not mark it as used, so it is not one-use there (unlike <see cref="LoginWithMagicCodeAsync"/>).
    /// </summary>
    public async Task<string> CreateMagicCodeAsync(int userID)
    {
        if (userID <= 0)
            throw new ArgumentException("UserID must be greater than 0", nameof(userID));

        var code = RandomNumberGenerator.GetHexString(32, lowercase: true);
        await _dataAccess.SaveMagicCode(userID, code, MagicCodeLifetime);
        return code;
    }

    /// <summary>
    /// Changes a password, or throws <see cref="UnauthorizedAccessException"/> when the current password is wrong,
    /// and <see cref="TooManyAttemptsException"/> after too many attempts.
    /// </summary>
    public async Task ChangePasswordAsync(int userID, string password, string newPassword)
    {
        if (userID <= 0)
            throw new ArgumentException("UserID must be greater than 0", nameof(userID));

        if (string.IsNullOrWhiteSpace(password))
            throw new ArgumentNullException(nameof(password));

        CheckNewPassword(newPassword);

        var attemptsKey = await _passwordAttempts.CountChangeAsync(userID);
        var user = await _dataAccess.GetUserByID(userID);
        var currentHash = PasswordHasher.Hash(password, _authenticationInfo.Salt);
        if (user == null || !PasswordHasher.Matches(currentHash, user.PasswordHash))
        {
            _log.LogWarning("[{Class}.{Method}] Wrong current password for user {UserID}.", _class, nameof(ChangePasswordAsync), userID);
            throw new UnauthorizedAccessException();
        }

        await _passwordAttempts.ResetAsync(attemptsKey);
        // An unused password link must not work after this. Before saving, so an error here doesn't hide that the password was changed.
        await _resetDataAccess.DeleteResetCode(userID);

        if (!await _dataAccess.SavePassword(userID, currentHash, PasswordHasher.Hash(newPassword, _authenticationInfo.Salt)))
        {
            _log.LogWarning("[{Class}.{Method}] Password of user {UserID} was changed by a parallel request.", _class, nameof(ChangePasswordAsync), userID);
            throw new UnauthorizedAccessException();
        }

        _log.LogInformation("[{Class}.{Method}] Password changed for user {UserID}.", _class, nameof(ChangePasswordAsync), userID);
    }

    /// <summary>The rule for all new passwords. Older, shorter ones still work for logging in.</summary>
    internal static void CheckNewPassword(string? newPassword)
    {
        if (string.IsNullOrWhiteSpace(newPassword) || newPassword.Length < MinimumPasswordLength)
            throw new ArgumentException("New password is too short.", nameof(newPassword));
    }
}
