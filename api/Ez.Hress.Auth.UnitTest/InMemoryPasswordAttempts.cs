using Ez.Hress.Auth.Entities;
using Ez.Hress.Auth.UseCases;
using Microsoft.Extensions.Logging;
using Moq;

namespace Ez.Hress.Auth.UnitTest;

/// <summary>Behaves like the table: a save only succeeds on the version that was read.</summary>
internal sealed class InMemoryPasswordAttempts : IPasswordAttemptsDataAccess
{
    private readonly Dictionary<string, PasswordAttempts> _rows = [];
    private int _version;

    public IReadOnlyCollection<string> Keys => _rows.Keys;

    public static PasswordAttemptsInteractor Interactor(IPasswordAttemptsDataAccess? dataAccess = null, TimeProvider? time = null) =>
        new(new SessionInfo("session-key-session-key-session-key-0123456789", "issuer", TimeSpan.FromDays(30)),
            dataAccess ?? new InMemoryPasswordAttempts(), time ?? TimeProvider.System, Mock.Of<ILogger<PasswordAttemptsInteractor>>());

    public async Task<PasswordAttempts?> GetPasswordAttempts(string key)
    {
        PasswordAttempts? found;
        lock (_rows)
            found = _rows.GetValueOrDefault(key);
        await Task.Yield(); // Lets parallel attempts read the same version.
        return found;
    }

    public Task<bool> SavePasswordAttempts(string key, PasswordAttempts attempts)
    {
        lock (_rows)
        {
            if (_rows.GetValueOrDefault(key)?.Version != attempts.Version)
                return Task.FromResult(false);
            _rows[key] = attempts with { Version = (++_version).ToString() };
            return Task.FromResult(true);
        }
    }

    public Task DeletePasswordAttempts(string key)
    {
        lock (_rows)
            _rows.Remove(key);
        return Task.CompletedTask;
    }
}
