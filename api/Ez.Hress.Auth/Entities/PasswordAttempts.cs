namespace Ez.Hress.Auth.Entities;

/// <summary>Recent password attempts for one user or typed username. An attempt is counted before the password is checked.</summary>
/// <param name="Version">Storage version it was read at, or null when it hasn't been saved before.</param>
public record PasswordAttempts(int Count, DateTimeOffset LastAttempt, DateTimeOffset BlockedUntil, string? Version);
