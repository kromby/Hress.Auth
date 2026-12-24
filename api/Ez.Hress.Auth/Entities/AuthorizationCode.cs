namespace Ez.Hress.Auth.Entities;

/// <summary>What a one-use authorization code was issued for. The code itself is never stored, only its hash.</summary>
public record AuthorizationCode(string ClientID, string RedirectUri, string CodeChallenge, int UserID, DateTimeOffset Expires);
