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
    /// Existing users are counted by id: SQL Server finds the same user for many spellings (case, trailing spaces, full-width
    /// letters), and each must not get its own count. Unknown usernames are counted too, so the limit doesn't show which exist.
    /// </summary>
    /// <returns>Key for <see cref="ResetAsync"/>.</returns>
    /// <exception cref="TooManyAttemptsException">The password must not be checked.</exception>
    public Task<string> CountLoginAsync(int? userID, string username) =>
        CountAsync(userID is > 0 ? $"login-id:{userID}" : $"login-name:{Normalize(username)}", userID);

    /// <summary>Same as <see cref="CountLoginAsync"/>, for the current password when changing it. A separate count, so guessing at login can't block it.</summary>
    public Task<string> CountChangeAsync(int userID) => CountAsync($"change-id:{userID}", userID);

    /// <summary>Starts over after a correct password.</summary>
    public Task ResetAsync(string key) => _dataAccess.DeletePasswordAttempts(key);

    private async Task<string> CountAsync(string subject, int? userID)
    {
        // Keyed hash, never the typed text: people sometimes type their password in the username field.
        var key = Convert.ToHexString(HMACSHA256.HashData(_key, Encoding.UTF8.GetBytes(subject)));

        for (var i = 0; i < MaximumTries; i++)
        {
            var now = _timeProvider.GetUtcNow();
            var attempts = await _dataAccess.GetPasswordAttempts(key);

            if (attempts != null && attempts.BlockedUntil > now)
            {
                _log.LogWarning("[{Class}.{Method}] Refused after {Count} attempts. Matched user: {UserID}", _class, nameof(CountAsync), attempts.Count, userID);
                throw new TooManyAttemptsException(attempts.BlockedUntil - now);
            }

            var count = attempts == null || now - attempts.LastAttempt > ForgetAfter ? 1 : attempts.Count + 1;
            if (await _dataAccess.SavePasswordAttempts(key, new PasswordAttempts(count, now, now + Wait(count), attempts?.Version)))
                return key;

            // A parallel attempt was counted first. Read again, so every attempt is counted.
        }

        _log.LogWarning("[{Class}.{Method}] Refused: too many parallel attempts. Matched user: {UserID}", _class, nameof(CountAsync), userID);
        throw new TooManyAttemptsException(TimeSpan.FromSeconds(1));
    }

    private static TimeSpan Wait(int count)
    {
        if (count < FreeAttempts)
            return TimeSpan.Zero;

        var wait = FirstWait * Math.Pow(2, Math.Min(count - FreeAttempts, 10));
        return wait < MaximumWait ? wait : MaximumWait;
    }

    /// <summary>Close to how SQL Server compares usernames, so an unknown username is counted like an existing one.</summary>
    private static string Normalize(string username)
    {
        try
        {
            return username.Normalize(NormalizationForm.FormKC).TrimEnd().ToUpperInvariant();
        }
        catch (ArgumentException)
        {
            // Not valid Unicode, e.g. half of an emoji.
            return username;
        }
    }
}
