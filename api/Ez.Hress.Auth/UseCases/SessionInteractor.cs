using Ez.Hress.Auth.Entities;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.Tokens;
using System.Globalization;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;

namespace Ez.Hress.Auth.UseCases;

/// <summary>
/// The auth app's login session: a signed JWT kept in an HttpOnly cookie on the auth domain.
/// It is never sent to client apps. They get access tokens through the OAuth flow.
/// </summary>
public class SessionInteractor
{
    private const string _class = nameof(SessionInteractor);
    private readonly SessionInfo _sessionInfo;
    private readonly UserLoginInteractor _userLogins;
    private readonly ILogger<SessionInteractor> _log;
    private readonly SymmetricSecurityKey _key;

    public SessionInteractor(SessionInfo sessionInfo, UserLoginInteractor userLogins, ILogger<SessionInteractor> log)
    {
        ArgumentNullException.ThrowIfNull(sessionInfo);
        sessionInfo.Validate();

        _sessionInfo = sessionInfo;
        _userLogins = userLogins;
        _log = log;
        _key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(sessionInfo.Key));
    }

    public TimeSpan Lifetime => _sessionInfo.Lifetime;

    public string CreateSession(UserLogin login)
    {
        if (login.UserID <= 0)
            throw new ArgumentException("UserID must be greater than 0", nameof(login));

        var now = DateTime.UtcNow;
        List<Claim> claims =
        [
            new(JwtRegisteredClaimNames.Sub, login.UserID.ToString(CultureInfo.InvariantCulture)),
            new(JwtRegisteredClaimNames.AuthTime, new DateTimeOffset(now).ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture), ClaimValueTypes.Integer64),
            new(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString("N")),
        ];
        if (login.Stamp != null)
            claims.Add(new Claim(UserLogin.StampClaim, login.Stamp));

        var token = new JwtSecurityToken(
            _sessionInfo.Issuer,
            SessionInfo.Audience,
            claims,
            notBefore: now,
            expires: now.Add(_sessionInfo.Lifetime),
            signingCredentials: new SigningCredentials(_key, SecurityAlgorithms.HmacSha256));

        return new JwtSecurityTokenHandler().WriteToken(token);
    }

    /// <summary>Returns the login of a valid session that hasn't been ended, or null.</summary>
    public Task<UserLogin?> GetLoginAsync(string? session) => _userLogins.CheckAsync(Read(session));

    private UserLogin? Read(string? session)
    {
        if (string.IsNullOrWhiteSpace(session))
            return null;

        var handler = new JwtSecurityTokenHandler { MapInboundClaims = false };
        try
        {
            var principal = handler.ValidateToken(session, new TokenValidationParameters
            {
                ValidateIssuerSigningKey = true,
                IssuerSigningKey = _key,
                ValidAlgorithms = [SecurityAlgorithms.HmacSha256],
                ValidateIssuer = true,
                ValidIssuer = _sessionInfo.Issuer,
                ValidateAudience = true,
                ValidAudience = SessionInfo.Audience,
                ValidateLifetime = true,
                ClockSkew = TimeSpan.FromMinutes(1),
            }, out _);

            var sub = principal.FindFirst(JwtRegisteredClaimNames.Sub)?.Value;
            return int.TryParse(sub, NumberStyles.Integer, CultureInfo.InvariantCulture, out var userID) && userID > 0
                ? new UserLogin(userID, principal.FindFirst(UserLogin.StampClaim)?.Value)
                : null;
        }
        catch (Exception ex) when (ex is SecurityTokenException or ArgumentException)
        {
            _log.LogInformation("[{Class}.{Method}] Session is not valid: {Reason}", _class, nameof(Read), ex.GetType().Name);
            return null;
        }
    }
}
