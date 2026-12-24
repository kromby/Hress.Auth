namespace Ez.Hress.Auth.Entities;

/// <summary>A signed access token and how long it is valid.</summary>
public record AccessToken(string Value, TimeSpan Lifetime)
{
    /// <summary>Keeps the token out of logs and error messages.</summary>
    public override string ToString() => $"{nameof(AccessToken)} {{ Lifetime = {Lifetime} }}";
}
