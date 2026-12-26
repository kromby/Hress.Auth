namespace Ez.Hress.Auth.Entities;

/// <summary>What a one-use authorization code was issued for. The code itself is never stored, only its hash.</summary>
/// <param name="Stamp">See <see cref="UserLogin"/>.</param>
public record AuthorizationCode(string ClientID, string RedirectUri, string CodeChallenge, int UserID, DateTimeOffset Expires, string? Stamp = null);
