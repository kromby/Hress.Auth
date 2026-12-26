using Ez.Hress.Auth.Entities;
using Microsoft.Extensions.Logging;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Ez.Hress.Auth.UseCases;

/// <summary>Forgotten password: sends a one-use link by email, and sets the new password.</summary>
public class PasswordResetInteractor
{
    public static readonly TimeSpan CodeLifetime = TimeSpan.FromMinutes(30);

    /// <summary>Longer than any username or email address.</summary>
    public const int MaximumInputLength = 320;

    private const string _class = nameof(PasswordResetInteractor);
    private readonly AuthenticationInfo _authenticationInfo;
    private readonly IAuthenticationDataAccess _dataAccess;
    private readonly IPasswordResetDataAccess _resetDataAccess;
    private readonly PasswordAttemptsInteractor _attempts;
    private readonly UserLoginInteractor _userLogins;
    private readonly IEmailSender _emailSender;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger<PasswordResetInteractor> _log;

    public PasswordResetInteractor(AuthenticationInfo authenticationInfo, IAuthenticationDataAccess dataAccess, IPasswordResetDataAccess resetDataAccess, PasswordAttemptsInteractor attempts, UserLoginInteractor userLogins, IEmailSender emailSender, TimeProvider timeProvider, ILogger<PasswordResetInteractor> log)
    {
        ArgumentNullException.ThrowIfNull(authenticationInfo);
        authenticationInfo.Validate();

        _authenticationInfo = authenticationInfo;
        _dataAccess = dataAccess;
        _resetDataAccess = resetDataAccess;
        _attempts = attempts;
        _userLogins = userLogins;
        _emailSender = emailSender;
        _timeProvider = timeProvider;
        _log = log;
    }

    /// <summary>
    /// Sends a link to the user, or to each user when several share an email address. Says nothing about whether anyone was found,
    /// not even when sending fails.
    /// </summary>
    /// <param name="createLink">Makes the address of the page that takes the code.</param>
    /// <exception cref="TooManyAttemptsException">Thrown for existing and unknown users alike.</exception>
    public async Task RequestAsync(string usernameOrEmail, Func<string, string> createLink)
    {
        if (string.IsNullOrWhiteSpace(usernameOrEmail) || usernameOrEmail.Length > MaximumInputLength)
            throw new ArgumentException("A username or email address is required.", nameof(usernameOrEmail));

        // The same for everyone, so it shows nothing about the user. Before anything is counted or an earlier link is cancelled.
        if (!_emailSender.IsSetUp)
            throw new InvalidOperationException("Email is not set up, so no password link can be sent.");

        var input = usernameOrEmail.Trim();
        await _attempts.CountResetRequestAsync(input);

        var found = await _dataAccess.GetPasswordResetRecipients(input);
        // One address per user: the one that was typed, otherwise the newest. SQL Server also accepts other spellings, so check again.
        var recipients = found
            .Where(r => UsernameNormalizer.AreSame(r.Username, input) || UsernameNormalizer.AreSame(r.Email, input))
            .GroupBy(r => r.UserID)
            .Select(g => g.FirstOrDefault(r => UsernameNormalizer.AreSame(r.Email, input)) ?? g.First())
            .ToList();

        _log.LogInformation("[{Class}.{Method}] Password link requested. Matching users: {Count}", _class, nameof(RequestAsync), recipients.Count);

        await Task.WhenAll(recipients.Select(r => TryAsync(() => SendLinkAsync(r, createLink), "Sending the password link", r.UserID)));
    }

    /// <summary>Sets a new password with the code from a link, and ends all the user's logins.</summary>
    /// <exception cref="InvalidResetCodeException">The link doesn't work, or not any more.</exception>
    public async Task ResetAsync(string code, string newPassword)
    {
        // Checked first, so a password that is too short doesn't use the link up.
        AuthenticationInteractor.CheckNewPassword(newPassword);

        var userID = ParseUserID(code);
        var saved = userID == null ? null : await _resetDataAccess.GetResetCode(userID.Value);
        if (userID == null || saved?.Version == null || saved.ExpiresAt <= _timeProvider.GetUtcNow() || !HashMatches(code, saved.CodeHash))
        {
            _log.LogWarning("[{Class}.{Method}] Password link is not valid.", _class, nameof(ResetAsync));
            throw new InvalidResetCodeException();
        }

        // Again: the user may have been locked or deleted after the link was sent.
        var recipient = await _dataAccess.GetPasswordResetRecipient(userID.Value);
        // Before the link is used up, so it still works if this fails.
        var login = recipient == null ? null : await _userLogins.EndAllAsync(userID.Value);
        if (recipient == null || login == null || !await _resetDataAccess.RedeemResetCode(userID.Value, saved.Version))
        {
            _log.LogWarning("[{Class}.{Method}] Password link of user {UserID} is already used, or the user is not active.", _class, nameof(ResetAsync), userID);
            throw new InvalidResetCodeException();
        }

        if (!await _dataAccess.ResetPassword(userID.Value, PasswordHasher.Hash(newPassword, _authenticationInfo.Salt)))
        {
            _log.LogWarning("[{Class}.{Method}] User {UserID} was locked or deleted in the meantime.", _class, nameof(ResetAsync), userID);
            throw new InvalidResetCodeException();
        }

        _log.LogInformation("[{Class}.{Method}] New password set for user {UserID}.", _class, nameof(ResetAsync), userID);

        // The password is saved. Nothing after this may make it look like it failed.
        await _userLogins.EndAllAgainAsync(login);
        await TryAsync(() => _attempts.ResetUserAsync(recipient.Username, recipient.UserID), "Resetting the attempt count", recipient.UserID);
        await TryAsync(() => _emailSender.SendPasswordChangedAsync(recipient), "Sending the password-changed email", recipient.UserID);
    }

    private async Task SendLinkAsync(PasswordResetRecipient recipient, Func<string, string> createLink)
    {
        try
        {
            // The same user can be asked for by username, email address and different spellings.
            await _attempts.CountResetEmailAsync(recipient.UserID);
        }
        catch (TooManyAttemptsException)
        {
            // Not passed on: it would show that the user exists.
            _log.LogWarning("[{Class}.{Method}] Too many password links for user {UserID}. Not sent.", _class, nameof(SendLinkAsync), recipient.UserID);
            return;
        }

        // The user id in front finds the row. Only the random part is secret.
        var code = string.Create(CultureInfo.InvariantCulture, $"{recipient.UserID}.{RandomNumberGenerator.GetHexString(64, lowercase: true)}");
        await _resetDataAccess.SaveResetCode(recipient.UserID, new PasswordResetCode(Hash(code), _timeProvider.GetUtcNow() + CodeLifetime));
        await _emailSender.SendPasswordResetAsync(recipient, createLink(code));
    }

    private async Task TryAsync(Func<Task> action, string description, int userID)
    {
        try
        {
            await action();
        }
        catch (Exception ex)
        {
            // Only the type: the message from the email service may hold the address.
            _log.LogError("[{Class}.{Method}] {Description} failed for user {UserID}: {Error}", _class, nameof(TryAsync), description, userID, ex.GetType().Name);
        }
    }

    private static int? ParseUserID(string? code)
    {
        var parts = (code ?? string.Empty).Split('.');
        return parts.Length == 2 && int.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out var userID) && userID > 0 ? userID : null;
    }

    private static string Hash(string code) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(code)));

    private static bool HashMatches(string code, string savedHash) =>
        CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(Hash(code)), Encoding.ASCII.GetBytes(savedHash));
}
