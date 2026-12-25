using Ez.Hress.Auth.Entities;

namespace Ez.Hress.Auth.UseCases;

public interface IPasswordResetDataAccess
{
    /// <summary>Saves the user's code. Replaces an earlier one, so only the newest link works.</summary>
    Task SaveResetCode(int userID, PasswordResetCode code);

    Task<PasswordResetCode?> GetResetCode(int userID);

    /// <summary>Uses the code up. Returns false when it has been used or replaced since <paramref name="version"/> was read.</summary>
    Task<bool> RedeemResetCode(int userID, string version);

    /// <summary>Cancels the user's code, if there is one.</summary>
    Task DeleteResetCode(int userID);
}
