namespace Ez.Hress.Auth.Entities;

/// <summary>Recent password attempts for one username or user. An attempt is counted before the password is checked.</summary>
/// <param name="BlockedUntil">No password is checked before this time. Null when the next attempt is free.</param>
/// <param name="Version">Storage version it was read at, or null when it hasn't been saved before.</param>
public record PasswordAttempts(int Count, DateTimeOffset LastAttempt, DateTimeOffset? BlockedUntil, string? Version);
