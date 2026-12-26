using Ez.Hress.Auth.Entities;

namespace Ez.Hress.Auth.UseCases;

/// <summary>Creates the access tokens apps use. Keeps the token format and signing out of the use cases.</summary>
public interface ITokenIssuer
{
    AccessToken CreateAccessToken(UserLogin login);
}
