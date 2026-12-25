using Ez.Hress.Auth.Entities;

namespace Ez.Hress.Auth.UseCases;

public interface IPasswordAttemptsDataAccess
{
    /// <summary>Returns the attempts saved for the key, or null when there are none.</summary>
    Task<PasswordAttempts?> GetPasswordAttempts(string key);

    /// <summary>Saves the attempts if nobody else has saved since <see cref="PasswordAttempts.Version"/> was read. Otherwise returns false.</summary>
    Task<bool> SavePasswordAttempts(string key, PasswordAttempts attempts);

    Task DeletePasswordAttempts(string key);
}
