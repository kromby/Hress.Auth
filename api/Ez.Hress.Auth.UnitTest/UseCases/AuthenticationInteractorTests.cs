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
        _interactor = new AuthenticationInteractor(new AuthenticationInfo(Key, "issuer", "audience", Salt), _dataAccess.Object, _tokenIssuer.Object, Mock.Of<ILogger<AuthenticationInteractor>>());
    }

    [Fact]
    public async Task VerifyPassword_CorrectPassword_ReturnsUserIdAndSavesLogin()
    {
        _dataAccess.Setup(x => x.GetUserByUsername("user")).ReturnsAsync(new UserCredentials(220, PasswordHasher.Hash("password", Salt)));

        var userID = await _interactor.VerifyPasswordAsync("user", "password", Ip);

        Assert.Equal(220, userID);
        _dataAccess.Verify(x => x.SaveLoginInformation(220, Ip), Times.Once);
    }

    [Fact]
    public async Task VerifyPassword_WrongPassword_Throws()
    {
        _dataAccess.Setup(x => x.GetUserByUsername("user")).ReturnsAsync(new UserCredentials(220, PasswordHasher.Hash("password", Salt)));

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
        _dataAccess.Setup(x => x.GetUserByUsername("user")).ReturnsAsync(new UserCredentials(220, null));
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => _interactor.VerifyPasswordAsync("user", "password", Ip));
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
        _tokenIssuer.Setup(x => x.CreateAccessToken(220)).Returns(new AccessToken("token-for-220", TimeSpan.FromDays(7)));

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
        var interactor = new AuthenticationInteractor(new AuthenticationInfo(Key, "issuer", "audience", Salt), _dataAccess.Object, _tokenIssuer.Object, log.Object);

        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => interactor.VerifyPasswordAsync("typed-by-mistake", "x", Ip));

        var logged = Assert.Single(log.Invocations, i => i.Method.Name == nameof(ILogger.Log));
        Assert.DoesNotContain("typed-by-mistake", logged.Arguments[2].ToString());
    }
}
