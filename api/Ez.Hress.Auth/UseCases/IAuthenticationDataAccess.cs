using Ez.Hress.Auth.Entities;

namespace Ez.Hress.Auth.UseCases;

public interface IAuthenticationDataAccess
{
    /// <summary>Returns the credentials for a username, or null when the user doesn't exist, or is locked or deleted.</summary>
    Task<UserCredentials?> GetUserByUsername(string username);

    /// <summary>Returns the credentials for a user id, or null when the user doesn't exist, or is locked or deleted.</summary>
    Task<UserCredentials?> GetUserByID(int userID);

    /// <summary>Replaces the password hash if it is still <paramref name="currentHash"/>. Returns false when it has changed in the meantime.</summary>
    Task<bool> SavePassword(int userID, string currentHash, string newHash);

    /// <summary>Sets the password hash of an active user, whatever it was. Returns false when the user is locked or deleted.</summary>
    Task<bool> ResetPassword(int userID, string newHash);

    /// <summary>Active users with this username or email address. A user has one entry per valid email address, newest first.</summary>
    Task<IReadOnlyList<PasswordResetRecipient>> GetPasswordResetRecipients(string usernameOrEmail);

    /// <summary>An active user with their newest email address, or null.</summary>
    Task<PasswordResetRecipient?> GetPasswordResetRecipient(int userID);

    Task SaveMagicCode(int userID, string code, TimeSpan lifetime);

    /// <summary>Marks a valid, unexpired magic code as used and returns its user id. Returns 0 when the code is unknown, expired or already used.</summary>
    Task<int> RedeemMagicCode(string code);

    /// <summary>Makes the user's unused magic codes worthless.</summary>
    Task CancelMagicCodes(int userID);

    Task SaveLoginInformation(int userID, string ipAddress);
}
