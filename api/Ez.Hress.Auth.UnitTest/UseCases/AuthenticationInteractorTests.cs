using Ez.Hress.Auth.Entities;
using Ez.Hress.Auth.UseCases;
using Microsoft.Extensions.Logging;
using Moq;

namespace Ez.Hress.Auth.UnitTest.UseCases;

public class AuthenticationInteractorTests
{
    private const string Key = "keyKEYkey1234.#keyKEYkey1234.#keyKEYkey1234.#keyKEYkey1234.#";
    private const string Salt = "salt";
    private const string Ip = "127.0.0.1";

    private readonly Mock<IAuthenticationDataAccess> _dataAccess = new();
    private readonly Mock<ITokenIssuer> _tokenIssuer = new();
    private readonly AuthenticationInteractor _interactor;

    public AuthenticationInteractorTests()
    {
        _interactor = new AuthenticationInteractor(new AuthenticationInfo(Key, "issuer", "audience", Salt), _dataAccess.Object, Mock.Of<IPasswordResetDataAccess>(), _tokenIssuer.Object, InMemoryPasswordAttempts.Interactor(), TestLogins.Interactor(), Mock.Of<ILogger<AuthenticationInteractor>>());
    }

    [Fact]
    public async Task ChangePassword_CancelsPasswordLink()
    {
        var hash = PasswordHasher.Hash("password", Salt);
        var links = new Mock<IPasswordResetDataAccess>();
        _dataAccess.Setup(x => x.GetUserByID(220)).ReturnsAsync(new UserCredentials(220, "user", hash));
        _dataAccess.Setup(x => x.SavePassword(220, hash, It.IsAny<string>())).ReturnsAsync(true);
        var interactor = new AuthenticationInteractor(new AuthenticationInfo(Key, "issuer", "audience", Salt), _dataAccess.Object, links.Object, _tokenIssuer.Object, InMemoryPasswordAttempts.Interactor(), TestLogins.Interactor(), Mock.Of<ILogger<AuthenticationInteractor>>());

        await interactor.ChangePasswordAsync(220, "password", "new password");

        links.Verify(x => x.DeleteResetCode(220), Times.Once);
    }

    [Fact]
    public async Task VerifyPassword_CorrectPassword_ReturnsUserIdAndSavesLogin()
    {
        _dataAccess.Setup(x => x.GetUserByUsername("user")).ReturnsAsync(new UserCredentials(220, "user", PasswordHasher.Hash("password", Salt)));
        _dataAccess.Setup(x => x.GetUserByID(220)).ReturnsAsync(new UserCredentials(220, "user", PasswordHasher.Hash("password", Salt)));

        var login = await _interactor.VerifyPasswordAsync("user", "password", Ip);

        Assert.Equal(new UserLogin(220), login);
        _dataAccess.Verify(x => x.SaveLoginInformation(220, Ip), Times.Once);
    }

    [Fact]
    public async Task VerifyPassword_ShortPassword_StillWorks()
    {
        // The minimum length is for new passwords only. Users with an older, shorter one must be able to log in and change it.
        var hash = PasswordHasher.Hash("abc", Salt);
        _dataAccess.Setup(x => x.GetUserByUsername("user")).ReturnsAsync(new UserCredentials(220, "user", hash));
        _dataAccess.Setup(x => x.GetUserByID(220)).ReturnsAsync(new UserCredentials(220, "user", hash));
        _dataAccess.Setup(x => x.GetUserByID(220)).ReturnsAsync(new UserCredentials(220, "user", hash));
        _dataAccess.Setup(x => x.SavePassword(220, hash, It.IsAny<string>())).ReturnsAsync(true);

        Assert.Equal(new UserLogin(220), await _interactor.VerifyPasswordAsync("user", "abc", Ip));
        await _interactor.ChangePasswordAsync(220, "abc", "new password");
    }

    [Fact]
    public async Task VerifyPassword_WrongPassword_Throws()
    {
        _dataAccess.Setup(x => x.GetUserByUsername("user")).ReturnsAsync(new UserCredentials(220, "user", PasswordHasher.Hash("password", Salt)));
        _dataAccess.Setup(x => x.GetUserByID(220)).ReturnsAsync(new UserCredentials(220, "user", PasswordHasher.Hash("password", Salt)));

        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => _interactor.VerifyPasswordAsync("user", "wrong", Ip));
        _dataAccess.Verify(x => x.SaveLoginInformation(It.IsAny<int>(), It.IsAny<string>()), Times.Never);
    }

    [Fact]
    public async Task VerifyPassword_UnknownUser_Throws()
    {
        _dataAccess.Setup(x => x.GetUserByUsername("nobody")).ReturnsAsync((UserCredentials?)null);
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => _interactor.VerifyPasswordAsync("nobody", "password", Ip));
    }

    [Fact]
    public async Task VerifyPassword_UserWithoutPassword_Throws()
    {
        _dataAccess.Setup(x => x.GetUserByUsername("user")).ReturnsAsync(new UserCredentials(220, "user", null));
        _dataAccess.Setup(x => x.GetUserByID(220)).ReturnsAsync(new UserCredentials(220, "user", null));
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => _interactor.VerifyPasswordAsync("user", "password", Ip));
    }

    [Theory]
    [InlineData("user")]
    [InlineData("nobody")]
    public async Task VerifyPassword_TooManyWrong_RefusesEvenCorrectPassword(string username)
    {
        _dataAccess.Setup(x => x.GetUserByUsername("user")).ReturnsAsync(new UserCredentials(220, "user", PasswordHasher.Hash("password", Salt)));
        _dataAccess.Setup(x => x.GetUserByID(220)).ReturnsAsync(new UserCredentials(220, "user", PasswordHasher.Hash("password", Salt)));

        for (var i = 0; i < PasswordAttemptsInteractor.FreeAttempts; i++)
            await Assert.ThrowsAsync<UnauthorizedAccessException>(() => _interactor.VerifyPasswordAsync(username, "wrong", Ip));

        await Assert.ThrowsAsync<TooManyAttemptsException>(() => _interactor.VerifyPasswordAsync(username, "password", Ip));
        _dataAccess.Verify(x => x.SaveLoginInformation(It.IsAny<int>(), It.IsAny<string>()), Times.Never);
    }

    [Theory]
    [InlineData("USER")]
    [InlineData("user  ")]
    [InlineData("ｕｓｅｒ")]
    public async Task VerifyPassword_AcceptedSpellings_ShareOneCount(string spelling)
    {
        // Like SQL Server, which finds the same user for all of these.
        _dataAccess.Setup(x => x.GetUserByUsername(It.IsAny<string>())).ReturnsAsync(new UserCredentials(220, "user", PasswordHasher.Hash("password", Salt)));
        _dataAccess.Setup(x => x.GetUserByID(220)).ReturnsAsync(new UserCredentials(220, "user", PasswordHasher.Hash("password", Salt)));
        Assert.Equal(new UserLogin(220), await _interactor.VerifyPasswordAsync(spelling, "password", Ip));

        for (var i = 0; i < PasswordAttemptsInteractor.FreeAttempts; i++)
            await Assert.ThrowsAsync<UnauthorizedAccessException>(() => _interactor.VerifyPasswordAsync("user", "wrong", Ip));
        await Assert.ThrowsAsync<TooManyAttemptsException>(() => _interactor.VerifyPasswordAsync(spelling, "password", Ip));
    }

    [Theory]
    [InlineData("user\u00AD")]
    [InlineData("us\u200Ber")]
    public async Task VerifyPassword_OtherSpellingSqlServerFinds_IsRefused(string spelling)
    {
        // It has a count of its own, so accepting it would get around the limit.
        _dataAccess.Setup(x => x.GetUserByUsername(spelling)).ReturnsAsync(new UserCredentials(220, "user", PasswordHasher.Hash("password", Salt)));
        _dataAccess.Setup(x => x.GetUserByID(220)).ReturnsAsync(new UserCredentials(220, "user", PasswordHasher.Hash("password", Salt)));
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => _interactor.VerifyPasswordAsync(spelling, "password", Ip));
    }

    [Theory]
    [InlineData("\t")]
    [InlineData("\u00A0")]
    [InlineData("\u00AD")]
    public async Task VerifyPassword_Limit_DoesNotShowWhichUsersExist(string suffix)
    {
        var answers = new List<Type>();
        foreach (var exists in new[] { true, false })
        {
            var dataAccess = new Mock<IAuthenticationDataAccess>();
            if (exists)
                dataAccess.Setup(x => x.GetUserByUsername("user")).ReturnsAsync(new UserCredentials(220, "user", PasswordHasher.Hash("password", Salt)));
                dataAccess.Setup(x => x.GetUserByID(220)).ReturnsAsync(new UserCredentials(220, "user", PasswordHasher.Hash("password", Salt)));
            var interactor = new AuthenticationInteractor(new AuthenticationInfo(Key, "issuer", "audience", Salt), dataAccess.Object, Mock.Of<IPasswordResetDataAccess>(), _tokenIssuer.Object,
                InMemoryPasswordAttempts.Interactor(), TestLogins.Interactor(), Mock.Of<ILogger<AuthenticationInteractor>>());

            for (var i = 0; i < PasswordAttemptsInteractor.FreeAttempts; i++)
                await Assert.ThrowsAsync<UnauthorizedAccessException>(() => interactor.VerifyPasswordAsync("user", "wrong", Ip));
            answers.Add((await Assert.ThrowsAnyAsync<Exception>(() => interactor.VerifyPasswordAsync("user" + suffix, "wrong", Ip))).GetType());
        }
        Assert.Equal(answers[0], answers[1]);
    }

    [Fact]
    public async Task ChangePassword_CorrectPassword_StartsCountOver()
    {
        var hash = PasswordHasher.Hash("old password", Salt);
        _dataAccess.Setup(x => x.GetUserByID(220)).ReturnsAsync(new UserCredentials(220, "user", hash));
        _dataAccess.Setup(x => x.SavePassword(220, hash, It.IsAny<string>())).ReturnsAsync(true);

        for (var round = 0; round < 2; round++)
        {
            for (var i = 1; i < PasswordAttemptsInteractor.FreeAttempts; i++)
                await Assert.ThrowsAsync<UnauthorizedAccessException>(() => _interactor.ChangePasswordAsync(220, "wrong", "new password"));
            await _interactor.ChangePasswordAsync(220, "old password", "new password");
        }
    }

    [Fact]
    public async Task VerifyPassword_CorrectPassword_StartsCountOver()
    {
        _dataAccess.Setup(x => x.GetUserByUsername("user")).ReturnsAsync(new UserCredentials(220, "user", PasswordHasher.Hash("password", Salt)));
        _dataAccess.Setup(x => x.GetUserByID(220)).ReturnsAsync(new UserCredentials(220, "user", PasswordHasher.Hash("password", Salt)));

        for (var round = 0; round < 2; round++)
        {
            for (var i = 1; i < PasswordAttemptsInteractor.FreeAttempts; i++)
                await Assert.ThrowsAsync<UnauthorizedAccessException>(() => _interactor.VerifyPasswordAsync("user", "wrong", Ip));
            Assert.Equal(new UserLogin(220), await _interactor.VerifyPasswordAsync("user", "password", Ip));
        }
    }

    [Fact]
    public async Task PasswordChecks_AttemptsCannotBeCounted_AreRefused()
    {
        // Deliberate: without the count, guessing would be unlimited.
        var hash = PasswordHasher.Hash("password", Salt);
        _dataAccess.Setup(x => x.GetUserByUsername("user")).ReturnsAsync(new UserCredentials(220, "user", hash));
        _dataAccess.Setup(x => x.GetUserByID(220)).ReturnsAsync(new UserCredentials(220, "user", hash));
        _dataAccess.Setup(x => x.GetUserByID(220)).ReturnsAsync(new UserCredentials(220, "user", hash));
        var broken = new Mock<IPasswordAttemptsDataAccess>();
        broken.Setup(x => x.GetPasswordAttempts(It.IsAny<string>())).ThrowsAsync(new InvalidOperationException("storage is down"));
        var interactor = new AuthenticationInteractor(new AuthenticationInfo(Key, "issuer", "audience", Salt), _dataAccess.Object, Mock.Of<IPasswordResetDataAccess>(), _tokenIssuer.Object,
            InMemoryPasswordAttempts.Interactor(broken.Object), TestLogins.Interactor(), Mock.Of<ILogger<AuthenticationInteractor>>());

        await Assert.ThrowsAsync<InvalidOperationException>(() => interactor.VerifyPasswordAsync("user", "password", Ip));
        await Assert.ThrowsAsync<InvalidOperationException>(() => interactor.ChangePasswordAsync(220, "password", "new password"));
        _dataAccess.Verify(x => x.SavePassword(It.IsAny<int>(), It.IsAny<string>(), It.IsAny<string>()), Times.Never);
    }

    [Fact]
    public async Task ChangePassword_TooManyWrong_IsRefusedButLoginStillWorks()
    {
        var hash = PasswordHasher.Hash("old password", Salt);
        _dataAccess.Setup(x => x.GetUserByID(220)).ReturnsAsync(new UserCredentials(220, "user", hash));
        _dataAccess.Setup(x => x.GetUserByUsername("user")).ReturnsAsync(new UserCredentials(220, "user", hash));
        _dataAccess.Setup(x => x.GetUserByID(220)).ReturnsAsync(new UserCredentials(220, "user", hash));

        for (var i = 0; i < PasswordAttemptsInteractor.FreeAttempts; i++)
            await Assert.ThrowsAsync<UnauthorizedAccessException>(() => _interactor.ChangePasswordAsync(220, "wrong", "new password"));

        await Assert.ThrowsAsync<TooManyAttemptsException>(() => _interactor.ChangePasswordAsync(220, "old password", "new password"));
        Assert.Equal(new UserLogin(220), await _interactor.VerifyPasswordAsync("user", "old password", Ip));
    }

    [Theory]
    [InlineData("", "password")]
    [InlineData("user", "")]
    [InlineData(" ", " ")]
    public async Task VerifyPassword_MissingInput_ThrowsArgumentNull(string username, string password)
    {
        await Assert.ThrowsAsync<ArgumentNullException>(() => _interactor.VerifyPasswordAsync(username, password, Ip));
    }

    [Fact]
    public async Task LoginWithMagicCode_ValidCode_ReturnsTokenForUser()
    {
        _dataAccess.Setup(x => x.RedeemMagicCode("code")).ReturnsAsync(220);
        _tokenIssuer.Setup(x => x.CreateAccessToken(new UserLogin(220))).Returns(new AccessToken("token-for-220", TimeSpan.FromDays(7)));

        var jwt = await _interactor.LoginWithMagicCodeAsync("code", Ip);

        Assert.Equal("token-for-220", jwt);
        _dataAccess.Verify(x => x.SaveLoginInformation(220, Ip), Times.Once);
    }

    [Fact]
    public async Task LoginWithMagicCode_UsedOrUnknownCode_Throws()
    {
        _dataAccess.Setup(x => x.RedeemMagicCode("used")).ReturnsAsync(0);
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => _interactor.LoginWithMagicCodeAsync("used", Ip));
        _dataAccess.Verify(x => x.SaveLoginInformation(It.IsAny<int>(), It.IsAny<string>()), Times.Never);
    }

    [Fact]
    public async Task LoginWithMagicCode_Missing_ThrowsArgumentNull()
    {
        await Assert.ThrowsAsync<ArgumentNullException>(() => _interactor.LoginWithMagicCodeAsync("", Ip));
    }

    [Fact]
    public async Task VerifyPassword_Failed_DoesNotLogUsername()
    {
        var log = new Mock<ILogger<AuthenticationInteractor>>();
        var interactor = new AuthenticationInteractor(new AuthenticationInfo(Key, "issuer", "audience", Salt), _dataAccess.Object, Mock.Of<IPasswordResetDataAccess>(), _tokenIssuer.Object, InMemoryPasswordAttempts.Interactor(), TestLogins.Interactor(), log.Object);

        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => interactor.VerifyPasswordAsync("typed-by-mistake", "x", Ip));

        var logged = Assert.Single(log.Invocations, i => i.Method.Name == nameof(ILogger.Log));
        Assert.DoesNotContain("typed-by-mistake", logged.Arguments[2].ToString());
    }

    [Fact]
    public async Task CreateMagicCode_IsDifferentEveryTime()
    {
        Assert.NotEqual(await _interactor.CreateMagicCodeAsync(220), await _interactor.CreateMagicCodeAsync(220));
    }

    [Fact]
    public async Task CreateMagicCode_InvalidUser_Throws()
    {
        await Assert.ThrowsAsync<ArgumentException>(() => _interactor.CreateMagicCodeAsync(0));
    }

    [Fact]
    public async Task ChangePassword_NewPasswordWorksOnNextLogin()
    {
        var hash = PasswordHasher.Hash("old password", Salt);
        _dataAccess.Setup(x => x.GetUserByID(220)).ReturnsAsync(() => new UserCredentials(220, "user", hash));
        _dataAccess.Setup(x => x.GetUserByUsername("user")).ReturnsAsync(() => new UserCredentials(220, "user", hash));
        _dataAccess.Setup(x => x.SavePassword(220, hash, It.IsAny<string>())).Callback((int _, string _, string saved) => hash = saved).ReturnsAsync(true);

        await _interactor.ChangePasswordAsync(220, "old password", "nýtt lykilorð");

        Assert.Equal(220, (await _interactor.VerifyPasswordAsync("user", "nýtt lykilorð", Ip)).UserID);
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => _interactor.VerifyPasswordAsync("user", "old password", Ip));
    }

    [Fact]
    public async Task ChangePassword_ChangedByParallelRequest_Throws()
    {
        var hash = PasswordHasher.Hash("old password", Salt);
        _dataAccess.Setup(x => x.GetUserByID(220)).ReturnsAsync(new UserCredentials(220, "user", hash));
        _dataAccess.Setup(x => x.SavePassword(220, hash, It.IsAny<string>())).ReturnsAsync(false);
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => _interactor.ChangePasswordAsync(220, "old password", "new password"));
    }

    [Fact]
    public async Task ChangePassword_InvalidUser_Throws()
    {
        await Assert.ThrowsAsync<ArgumentException>(() => _interactor.ChangePasswordAsync(0, "old password", "new password"));
    }

    [Fact]
    public async Task ChangePassword_UnknownUserOrNoPassword_Throws()
    {
        _dataAccess.Setup(x => x.GetUserByID(221)).ReturnsAsync(new UserCredentials(221, "user", null));
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => _interactor.ChangePasswordAsync(220, "old password", "new password"));
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => _interactor.ChangePasswordAsync(221, "old password", "new password"));
        _dataAccess.Verify(x => x.SavePassword(It.IsAny<int>(), It.IsAny<string>(), It.IsAny<string>()), Times.Never);
    }
}
