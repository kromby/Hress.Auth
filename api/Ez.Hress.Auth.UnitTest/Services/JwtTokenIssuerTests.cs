using Ez.Hress.Auth.Entities;
using Ez.Hress.Auth.Services;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;

namespace Ez.Hress.Auth.UnitTest.Services;

public class JwtTokenIssuerTests
{
    private const string Key = "keyKEYkey1234.#keyKEYkey1234.#keyKEYkey1234.#keyKEYkey1234.#";
    private readonly JwtTokenIssuer _issuer = new(new AuthenticationInfo(Key, "issuer", "audience", "salt"));

    /// <summary>Validates exactly like Hress.Org's AuthenticationInteractor.DecryptToken, so its API keeps accepting our tokens.</summary>
    [Fact]
    public void CreateAccessToken_IsAcceptedByHressOrg()
    {
        var principal = new JwtSecurityTokenHandler().ValidateToken(_issuer.CreateAccessToken(new UserLogin(220)).Value, new TokenValidationParameters
        {
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(Key)),
            ValidateIssuer = true,
            ValidIssuer = "issuer",
            ValidateAudience = true,
            ValidAudience = "audience",
        }, out _);
        Assert.Equal("220", principal.Claims.First(c => c.Type == ClaimTypes.NameIdentifier).Value);
    }

    [Fact]
    public void CreateAccessToken_ExpiresInSevenDays()
    {
        var accessToken = _issuer.CreateAccessToken(new UserLogin(220));
        var token = new JwtSecurityTokenHandler().ReadJwtToken(accessToken.Value);

        Assert.Equal(TimeSpan.FromDays(7), accessToken.Lifetime);
        Assert.InRange(token.ValidTo, DateTime.UtcNow.AddDays(7).AddMinutes(-1), DateTime.UtcNow.AddDays(7).AddMinutes(1));
        Assert.Equal("HS256", token.Header.Alg);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void CreateAccessToken_InvalidUser_Throws(int userID)
    {
        Assert.Throws<ArgumentException>(() => _issuer.CreateAccessToken(new UserLogin(userID)));
    }

    [Fact]
    public void Constructor_ShortKey_Throws()
    {
        Assert.Throws<ArgumentException>(() => new JwtTokenIssuer(new AuthenticationInfo("short", "issuer", "audience", "salt")));
    }
}
