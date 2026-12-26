using Ez.Hress.Auth.Entities;
using Ez.Hress.Auth.UseCases;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.Tokens;
using System.Globalization;
using System.IdentityModel.Tokens.Jwt;
using System.Text;

namespace Ez.Hress.Auth.Services;

/// <summary>Validates the tokens <see cref="JwtTokenIssuer"/> creates.</summary>
public class JwtTokenValidator : ITokenValidator
{
    private const string _class = nameof(JwtTokenValidator);
    private readonly TokenValidationParameters _parameters;
    private readonly ILogger<JwtTokenValidator> _log;

    public JwtTokenValidator(AuthenticationInfo authenticationInfo, ILogger<JwtTokenValidator> log)
    {
        ArgumentNullException.ThrowIfNull(authenticationInfo);
        authenticationInfo.Validate();

        _parameters = new TokenValidationParameters
        {
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(authenticationInfo.Key)),
            ValidAlgorithms = [SecurityAlgorithms.HmacSha256],
            ValidateIssuer = true,
            ValidIssuer = authenticationInfo.Issuer,
            ValidateAudience = true,
            ValidAudience = authenticationInfo.Audience,
            ValidateLifetime = true,
            ClockSkew = TimeSpan.FromMinutes(1),
        };
        _log = log;
    }

    public UserLogin? GetLogin(string? token)
    {
        if (string.IsNullOrWhiteSpace(token))
            return null;

        try
        {
            var principal = new JwtSecurityTokenHandler { MapInboundClaims = false }.ValidateToken(token, _parameters, out _);
            var sub = principal.FindFirst(JwtRegisteredClaimNames.Sub)?.Value;
            return int.TryParse(sub, NumberStyles.Integer, CultureInfo.InvariantCulture, out var userID) && userID > 0
                ? new UserLogin(userID, principal.FindFirst(UserLogin.StampClaim)?.Value)
                : null;
        }
        catch (Exception ex) when (ex is SecurityTokenException or ArgumentException)
        {
            _log.LogInformation("[{Class}.{Method}] Token is not valid: {Reason}", _class, nameof(GetLogin), ex.GetType().Name);
            return null;
        }
    }
}
