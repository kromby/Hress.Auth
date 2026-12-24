namespace Ez.Hress.Auth.Entities;

/// <summary>Parameters of an OAuth 2.0 authorization request (RFC 6749 §4.1.1, RFC 7636 §4.3).</summary>
public record AuthorizeRequest(string? ResponseType, string? ClientID, string? RedirectUri, string? State, string? CodeChallenge, string? CodeChallengeMethod);
