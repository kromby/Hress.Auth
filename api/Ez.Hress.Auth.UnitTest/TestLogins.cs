using Ez.Hress.Auth.Entities;
using Ez.Hress.Auth.UseCases;
using Microsoft.Extensions.Logging;
using Moq;

namespace Ez.Hress.Auth.UnitTest;

/// <summary>Behaves like the table: one stamp per user.</summary>
internal sealed class InMemoryLoginStamps : ILoginStampDataAccess
{
    public Dictionary<int, string> Rows { get; } = [];

    /// <summary>Runs before each save. Throw here to make it fail.</summary>
    public Action? OnSave { get; set; }

    public Task<string?> GetLoginStamp(int userID) => Task.FromResult(Rows.GetValueOrDefault(userID));

    public Task SaveLoginStamp(int userID, string stamp)
    {
        OnSave?.Invoke();
        Rows[userID] = stamp;
        return Task.CompletedTask;
    }
}

internal static class TestLogins
{
    /// <param name="users">Leave out to treat every user as active.</param>
    public static UserLoginInteractor Interactor(ILoginStampDataAccess? stamps = null, IAuthenticationDataAccess? users = null, ITokenValidator? validator = null)
    {
        if (users == null)
        {
            var everyone = new Mock<IAuthenticationDataAccess>();
            everyone.Setup(x => x.GetUserByID(It.IsAny<int>())).ReturnsAsync((int id) => new UserCredentials(id, "user", null));
            users = everyone.Object;
        }
        return new UserLoginInteractor(users, stamps ?? new InMemoryLoginStamps(), validator ?? Mock.Of<ITokenValidator>(), Mock.Of<ILogger<UserLoginInteractor>>());
    }

    public static SessionInteractor Sessions(UserLoginInteractor? logins = null) =>
        new(new SessionInfo("session-key-session-key-session-key-0123456789", "issuer", TimeSpan.FromDays(30)), logins ?? Interactor(), Mock.Of<ILogger<SessionInteractor>>());
}
