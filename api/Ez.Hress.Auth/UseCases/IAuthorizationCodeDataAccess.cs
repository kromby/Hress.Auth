using Ez.Hress.Auth.Entities;

namespace Ez.Hress.Auth.UseCases;

public interface IAuthorizationCodeDataAccess
{
    Task SaveAuthorizationCode(string codeHash, AuthorizationCode authorizationCode);

    /// <summary>
    /// Removes the code and returns what it was issued for, or null when it is unknown or already used.
    /// When called in parallel for the same code, only one caller gets it.
    /// </summary>
    Task<AuthorizationCode?> TakeAuthorizationCode(string codeHash);
}
