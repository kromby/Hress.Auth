using Ez.Hress.Auth.Entities;
using Ez.Hress.Auth.UseCases;

namespace Ez.Hress.Auth.UnitTest;

/// <summary>Behaves like the table: one row per user, and only the version that was read can be redeemed.</summary>
internal sealed class InMemoryPasswordResets : IPasswordResetDataAccess
{
    private int _version;

    public Dictionary<int, PasswordResetCode> Rows { get; } = [];

    public Task SaveResetCode(int userID, PasswordResetCode code)
    {
        lock (Rows)
            Rows[userID] = code with { Version = (++_version).ToString() };
        return Task.CompletedTask;
    }

    public async Task<PasswordResetCode?> GetResetCode(int userID)
    {
        PasswordResetCode? found;
        lock (Rows)
            found = Rows.GetValueOrDefault(userID);
        await Task.Yield();
        return found;
    }

    public Task<bool> RedeemResetCode(int userID, string version)
    {
        lock (Rows)
            return Task.FromResult(Rows.GetValueOrDefault(userID)?.Version == version && Rows.Remove(userID));
    }

    public Task DeleteResetCode(int userID)
    {
        lock (Rows)
            Rows.Remove(userID);
        return Task.CompletedTask;
    }
}
