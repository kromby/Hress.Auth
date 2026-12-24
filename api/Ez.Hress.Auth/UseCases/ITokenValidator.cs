namespace Ez.Hress.Auth.UseCases;

/// <summary>Checks access tokens this service issued.</summary>
public interface ITokenValidator
{
    /// <summary>Returns the user id of a valid access token, or null.</summary>
    int? GetUserID(string? token);
}
