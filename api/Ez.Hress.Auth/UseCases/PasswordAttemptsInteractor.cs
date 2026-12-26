using Ez.Hress.Auth.Entities;
using Microsoft.Extensions.Logging;
using System.Security.Cryptography;
using System.Text;

namespace Ez.Hress.Auth.UseCases;

/// <summary>
/// Limits password guesses. The first few attempts are free. After that, each attempt starts a wait that doubles up to a maximum.
/// If the storage is unavailable the exception goes through and no password is checked: without the count, guessing would
/// be unlimited, and logging in to an app needs the same storage for its one-use code anyway.
/// </summary>
public class PasswordAttemptsInteractor
{
    public const int FreeAttempts = 5;
    public static readonly TimeSpan FirstWait = TimeSpan.FromSeconds(30);
    public static readonly TimeSpan MaximumWait = TimeSpan.FromMinutes(15);

    /// <summary>The count starts over after this long without an attempt.</summary>
    public static readonly TimeSpan ForgetAfter = TimeSpan.FromDays(1);

    private const string _class = nameof(PasswordAttemptsInteractor);
    private const int MaximumTries = 10;
    private readonly IPasswordAttemptsDataAccess _dataAccess;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger<PasswordAttemptsInteractor> _log;
    private readonly byte[] _key;

    public PasswordAttemptsInteractor(SessionInfo sessionInfo, IPasswordAttemptsDataAccess dataAccess, TimeProvider timeProvider, ILogger<PasswordAttemptsInteractor> log)
    {
        ArgumentNullException.ThrowIfNull(sessionInfo);
        sessionInfo.Validate();

        _dataAccess = dataAccess;
        _timeProvider = timeProvider;
        _log = log;
        // A key of its own, derived so it needs no extra setting.
        _key = HKDF.DeriveKey(HashAlgorithmName.SHA256, Encoding.UTF8.GetBytes(sessionInfo.Key), 32, info: "hress-auth-password-attempts"u8.ToArray());
    }

    /// <summary>
    /// Counts an attempt to log in. Must be called before the password is checked.
    /// Counts by <see cref="UsernameNormalizer"/>, for existing and unknown usernames alike, so the limit doesn't show which exist.
    /// </summary>
    /// <returns>Key for <see cref="ResetAsync"/>.</returns>
    /// <exception cref="TooManyAttemptsException">The password must not be checked.</exception>
    public Task<string> CountLoginAsync(string username) => CountAsync(LoginSubject(username));

    /// <summary>Same as <see cref="CountLoginAsync"/>, for the current password when changing it. A separate count, so guessing at login can't block it.</summary>
    public Task<string> CountChangeAsync(int userID) => CountAsync(ChangeSubject(userID));

    /// <summary>Counts a request for a password link by the text typed, before the user is looked up. For existing and unknown users alike.</summary>
    public Task CountResetRequestAsync(string usernameOrEmail) => CountAsync($"reset:{UsernameNormalizer.Normalize(usernameOrEmail)}");

    /// <summary>Counts the password links sent to one user, however they were asked for.</summary>
    public Task CountResetEmailAsync(int userID) => CountAsync($"reset-email:{userID}");

    /// <summary>Starts over after a correct password.</summary>
    public Task ResetAsync(string key) => _dataAccess.DeletePasswordAttempts(key);

    /// <summary>Starts over after a new password was set with a link, so a user who had to wait can log in right away.</summary>
    public async Task ResetUserAsync(string username, int userID)
    {
        await ResetAsync(Key(LoginSubject(username)));
        await ResetAsync(Key(ChangeSubject(userID)));
    }

    private static string LoginSubject(string username) => $"login:{UsernameNormalizer.Normalize(username)}";

    private static string ChangeSubject(int userID) => $"change:{userID}";

    /// <summary>Keyed hash, never the typed text: people sometimes type their password in the username field.</summary>
    private string Key(string subject) => Convert.ToHexString(HMACSHA256.HashData(_key, Encoding.UTF8.GetBytes(subject)));

    private async Task<string> CountAsync(string subject)
    {
        var key = Key(subject);

        for (var i = 0; i < MaximumTries; i++)
        {
            var attempts = await _dataAccess.GetPasswordAttempts(key);
            var now = _timeProvider.GetUtcNow();

            if (attempts?.BlockedUntil is { } blockedUntil && blockedUntil > now)
            {
                _log.LogWarning("[{Class}.{Method}] Refused after {Count} attempts for {Key}.", _class, nameof(CountAsync), attempts.Count, key);
                throw new TooManyAttemptsException(blockedUntil - now);
            }

            var count = attempts == null || now - attempts.LastAttempt > ForgetAfter ? 1 : attempts.Count + 1;
            if (await _dataAccess.SavePasswordAttempts(key, new PasswordAttempts(count, now, now + Wait(count), attempts?.Version)))
                return key;

            // A parallel attempt was counted first. Read again, so every attempt is counted.
        }

        _log.LogWarning("[{Class}.{Method}] Refused: too many parallel attempts for {Key}.", _class, nameof(CountAsync), key);
        throw new TooManyAttemptsException(TimeSpan.FromSeconds(1));
    }

    /// <summary>Null when the next attempt is free. A time of "now" would block it if another instance's clock is a little behind.</summary>
    private static TimeSpan? Wait(int count)
    {
        if (count < FreeAttempts)
            return null;

        var wait = FirstWait * Math.Pow(2, Math.Min(count - FreeAttempts, 10));
        return wait < MaximumWait ? wait : MaximumWait;
    }
}
