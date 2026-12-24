using Ez.Hress.Auth.Entities;
using Ez.Hress.Auth.Services;
using Ez.Hress.Auth.UseCases;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.Tokens;
using Moq;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;

namespace Ez.Hress.Auth.UnitTest.Services;

public class JwtTokenValidatorTests
{
    private const string Key = "token-key-token-key-token-key-token-key-0123456789";
    private const string OtherKey = "other-key-other-key-other-key-other-key-0123456789";
    private readonly JwtTokenValidator _validator = new(new AuthenticationInfo(Key, "issuer", "audience", "salt"), Mock.Of<ILogger<JwtTokenValidator>>());

    [Fact]
    public void GetUserID_OwnToken_ReturnsUser()
    {
        var token = new JwtTokenIssuer(new AuthenticationInfo(Key, "issuer", "audience", "salt")).CreateAccessToken(220).Value;
        Assert.Equal(220, _validator.GetUserID(token));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("garbage")]
    [InlineData("a.b.c")]
    public void GetUserID_NotAToken_ReturnsNull(string? token)
    {
        Assert.Null(_validator.GetUserID(token));
    }

    [Theory]
    [InlineData(Key, "issuer", "audience", "220", 5, 220)]
    [InlineData(OtherKey, "issuer", "audience", "220", 5, null)]
    [InlineData(Key, "someone-else", "audience", "220", 5, null)]
    [InlineData(Key, "issuer", "another-app", "220", 5, null)]
    [InlineData(Key, "issuer", "audience", "220", -5, null)]
    [InlineData(Key, "issuer", "audience", "0", 5, null)]
    [InlineData(Key, "issuer", "audience", "admin", 5, null)]
    public void GetUserID_ChecksEveryPart(string key, string issuer, string audience, string sub, int minutesUntilExpiry, int? expected)
    {
        Assert.Equal(expected, _validator.GetUserID(Token(issuer, audience, sub, minutesUntilExpiry, new SigningCredentials(new SymmetricSecurityKey(Encoding.UTF8.GetBytes(key)), SecurityAlgorithms.HmacSha256))));
    }

    [Fact]
    public void GetUserID_OtherAlgorithmWithRightKey_ReturnsNull()
    {
        // HS512 needs a longer key than HS256, so this test uses its own.
        var longKey = Key + Key;
        var validator = new JwtTokenValidator(new AuthenticationInfo(longKey, "issuer", "audience", "salt"), Mock.Of<ILogger<JwtTokenValidator>>());
        string Signed(string algorithm) => Token("issuer", "audience", "220", 5, new SigningCredentials(new SymmetricSecurityKey(Encoding.UTF8.GetBytes(longKey)), algorithm));

        Assert.Equal(220, validator.GetUserID(Signed(SecurityAlgorithms.HmacSha256)));
        Assert.Null(validator.GetUserID(Signed(SecurityAlgorithms.HmacSha512)));
    }

    [Fact]
    public void GetUserID_Unsigned_ReturnsNull()
    {
        Assert.Null(_validator.GetUserID(Token("issuer", "audience", "220", 5, null)));
    }

    [Fact]
    public void GetUserID_SessionWithSameKey_IsNotAnAccessToken()
    {
        var sessions = new SessionInteractor(new SessionInfo(Key, "issuer", TimeSpan.FromDays(1)), Mock.Of<ILogger<SessionInteractor>>());
        Assert.Null(_validator.GetUserID(sessions.CreateSession(220)));
    }

    private static string Token(string issuer, string audience, string sub, int minutesUntilExpiry, SigningCredentials? credentials)
    {
        var expires = DateTime.UtcNow.AddMinutes(minutesUntilExpiry);
        return new JwtSecurityTokenHandler().WriteToken(new JwtSecurityToken(issuer, audience, [new Claim("sub", sub)], expires.AddHours(-1), expires, credentials));
    }
}
