using Ez.Hress.Auth.Entities;

namespace Ez.Hress.Auth.UseCases;

/// <summary>Checks access tokens this service issued.</summary>
public interface ITokenValidator
{
    /// <summary>
    /// Returns the login behind a token with a valid signature that hasn't expired, or null.
    /// The login may have been ended: use <see cref="UserLoginInteractor.CheckTokenAsync"/>.
    /// </summary>
    UserLogin? GetLogin(string? token);
}
