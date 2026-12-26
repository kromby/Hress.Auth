using Ez.Hress.Auth.Entities;
using Ez.Hress.Auth.Services;
using Ez.Hress.Auth.UseCases;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.Tokens;
using Moq;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;

namespace Ez.Hress.Auth.UnitTest.UseCases;

public class SessionInteractorTests
{
    private const string SessionKey = "session-key-session-key-session-key-0123456789";
    private static SessionInteractor Create(string key = SessionKey, string issuer = "issuer", double days = 30, UserLoginInteractor? logins = null) =>
        new(new SessionInfo(key, issuer, TimeSpan.FromDays(days)), logins ?? TestLogins.Interactor(), Mock.Of<ILogger<SessionInteractor>>());

    [Fact]
    public async Task CreateSession_RoundTrips()
    {
        var interactor = Create();
        Assert.Equal(220, (await interactor.GetLoginAsync(interactor.CreateSession(new UserLogin(220))))?.UserID);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("garbage")]
    public async Task GetLogin_Invalid_ReturnsNull(string? session)
    {
        Assert.Null((await Create().GetLoginAsync(session))?.UserID);
    }

    [Fact]
    public async Task GetLogin_SignedWithOtherKey_ReturnsNull()
    {
        var other = Create(key: "another-session-key-another-session-key-0123");
        Assert.Null((await Create().GetLoginAsync(other.CreateSession(new UserLogin(220))))?.UserID);
    }

    [Fact]
    public async Task GetLogin_OtherIssuer_ReturnsNull()
    {
        Assert.Null((await Create().GetLoginAsync(Create(issuer: "someone-else").CreateSession(new UserLogin(220))))?.UserID);
    }

    [Fact]
    public async Task GetLogin_AccessTokenWithSameKey_IsNotASession()
    {
        // An access token must never be accepted as a session, even if keys were (wrongly) shared.
        var accessTokens = new JwtTokenIssuer(new AuthenticationInfo(SessionKey, "issuer", "audience", "salt"));
        Assert.Null((await Create().GetLoginAsync(accessTokens.CreateAccessToken(new UserLogin(220)).Value))?.UserID);
    }

    [Theory]
    [InlineData(5, 220)]
    [InlineData(-5, null)]
    public async Task GetLogin_ChecksExpiry(int minutesUntilExpiry, int? expected)
    {
        var expires = DateTime.UtcNow.AddMinutes(minutesUntilExpiry);
        var session = new JwtSecurityTokenHandler().WriteToken(new JwtSecurityToken(
            "issuer", SessionInfo.Audience, [new Claim(JwtRegisteredClaimNames.Sub, "220")],
            notBefore: expires.AddHours(-1), expires: expires,
            signingCredentials: new SigningCredentials(new SymmetricSecurityKey(Encoding.UTF8.GetBytes(SessionKey)), SecurityAlgorithms.HmacSha256)));

        Assert.Equal(expected, (await Create().GetLoginAsync(session))?.UserID);
    }

    [Fact]
    public void CreateSession_InvalidUser_Throws()
    {
        Assert.Throws<ArgumentException>(() => Create().CreateSession(new UserLogin(0)));
    }

    [Fact]
    public void Constructor_ShortKey_Throws()
    {
        Assert.Throws<ArgumentException>(() => Create(key: "short"));
    }
}
