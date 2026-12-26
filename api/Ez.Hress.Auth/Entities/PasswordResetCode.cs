namespace Ez.Hress.Auth.Entities;

/// <summary>A user's only valid password link. <see cref="Version"/> is set when read from storage.</summary>
public record PasswordResetCode(string CodeHash, DateTimeOffset ExpiresAt, string? Version = null);
