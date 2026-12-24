using Ez.Hress.Auth.Entities;

namespace Ez.Hress.Auth.UseCases;

public interface IAuthenticationDataAccess
{
    /// <summary>Returns the credentials for a username, or null when the user doesn't exist.</summary>
    Task<UserCredentials?> GetUserByUsername(string username);

    /// <summary>Returns the credentials for a user id, or null when the user doesn't exist.</summary>
    Task<UserCredentials?> GetUserByID(int userID);

    /// <summary>Replaces the password hash if it is still <paramref name="currentHash"/>. Returns false when it has changed in the meantime.</summary>
    Task<bool> SavePassword(int userID, string currentHash, string newHash);

    Task SaveMagicCode(int userID, string code, TimeSpan lifetime);

    /// <summary>Marks a valid, unexpired magic code as used and returns its user id. Returns 0 when the code is unknown, expired or already used.</summary>
    Task<int> RedeemMagicCode(string code);

    Task SaveLoginInformation(int userID, string ipAddress);
}
