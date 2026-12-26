using Ez.Hress.Auth.Entities;
using Ez.Hress.Auth.UseCases;
using Microsoft.IdentityModel.Tokens;
using System.Globalization;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;

namespace Ez.Hress.Auth.Services;

/// <summary>Access tokens in the same format Hress.Org issued: HS256 JWT, sub = user id, 7 days. The stamp ties it to the user's logins, see <see cref="UserLogin"/>.</summary>
public class JwtTokenIssuer : ITokenIssuer
{
    public static readonly TimeSpan TokenLifetime = TimeSpan.FromDays(7);

    private readonly AuthenticationInfo _authenticationInfo;
    private readonly SigningCredentials _credentials;

    public JwtTokenIssuer(AuthenticationInfo authenticationInfo)
    {
        ArgumentNullException.ThrowIfNull(authenticationInfo);
        authenticationInfo.Validate();

        _authenticationInfo = authenticationInfo;
        _credentials = new SigningCredentials(new SymmetricSecurityKey(Encoding.UTF8.GetBytes(authenticationInfo.Key)), SecurityAlgorithms.HmacSha256);
    }

    public AccessToken CreateAccessToken(UserLogin login)
    {
        if (login.UserID <= 0)
            throw new ArgumentException("UserID must be greater than 0", nameof(login));

        var now = DateTimeOffset.UtcNow;
        List<Claim> claims =
        [
            new(JwtRegisteredClaimNames.Sub, login.UserID.ToString(CultureInfo.InvariantCulture)),
            new(JwtRegisteredClaimNames.Iat, now.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture), ClaimValueTypes.Integer64),
            new(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString("N")),
        ];
        if (login.Stamp != null)
            claims.Add(new Claim(UserLogin.StampClaim, login.Stamp));

        var token = new JwtSecurityToken(
            _authenticationInfo.Issuer,
            _authenticationInfo.Audience,
            claims,
            expires: now.UtcDateTime.Add(TokenLifetime),
            signingCredentials: _credentials);

        return new AccessToken(new JwtSecurityTokenHandler().WriteToken(token), TokenLifetime);
    }
}
