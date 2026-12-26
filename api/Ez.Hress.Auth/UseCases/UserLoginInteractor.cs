using Ez.Hress.Auth.Entities;
using Microsoft.Extensions.Logging;
using System.Security.Cryptography;

namespace Ez.Hress.Auth.UseCases;

/// <summary>Decides whether a login still counts, and ends all of a user's logins at once.</summary>
public class UserLoginInteractor
{
    private const string _class = nameof(UserLoginInteractor);
    private readonly IAuthenticationDataAccess _dataAccess;
    private readonly ILoginStampDataAccess _stamps;
    private readonly ITokenValidator _tokenValidator;
    private readonly ILogger<UserLoginInteractor> _log;

    public UserLoginInteractor(IAuthenticationDataAccess dataAccess, ILoginStampDataAccess stamps, ITokenValidator tokenValidator, ILogger<UserLoginInteractor> log)
    {
        _dataAccess = dataAccess;
        _stamps = stamps;
        _tokenValidator = tokenValidator;
        _log = log;
    }

    /// <summary>
    /// A login with the user's current stamp. When a password is checked, get this first and check the password after,
    /// or a login with the old password could outlive a password change made at the same moment.
    /// </summary>
    public async Task<UserLogin> StartAsync(int userID) => new(userID, await _stamps.GetLoginStamp(userID));

    /// <summary>Returns the login if it still counts. Null when it has been ended, or the user is locked or deleted.</summary>
    public async Task<UserLogin?> CheckAsync(UserLogin? login)
    {
        if (login == null)
            return null;

        var stamp = _stamps.GetLoginStamp(login.UserID);
        var user = _dataAccess.GetUserByID(login.UserID);
        await Task.WhenAll(stamp, user);

        if (await stamp == login.Stamp && await user != null)
            return login;

        _log.LogInformation("[{Class}.{Method}] A login of user {UserID} has been ended, or the user is not active.", _class, nameof(CheckAsync), login.UserID);
        return null;
    }

    /// <summary>The login behind an access token, if the token is valid and the login still counts. Otherwise null.</summary>
    public Task<UserLogin?> CheckTokenAsync(string? token) => CheckAsync(_tokenValidator.GetLogin(token));

    /// <summary>Ends all the user's logins, in every browser and app. Returns a new login for the browser that should stay logged in.</summary>
    public async Task<UserLogin> EndAllAsync(int userID)
    {
        if (userID <= 0)
            throw new ArgumentException("UserID must be greater than 0", nameof(userID));

        var stamp = RandomNumberGenerator.GetHexString(32, lowercase: true);
        await _stamps.SaveLoginStamp(userID, stamp);
        // They carry no stamp, so an unused one would give a new login. After the stamp: no new ones can be made from an ended login.
        await _dataAccess.CancelMagicCodes(userID);
        _log.LogInformation("[{Class}.{Method}] All logins of user {UserID} ended.", _class, nameof(EndAllAsync), userID);
        return new UserLogin(userID, stamp);
    }

    /// <summary>
    /// Call right after a new password is saved, with the login from an <see cref="EndAllAsync"/> right before it.
    /// The first call ends the earlier logins, and makes sure that they can be ended before the password changes.
    /// This one ends a login with the old password from in between. A failure is only logged: the password is changed.
    /// </summary>
    public async Task<UserLogin> EndAllAgainAsync(UserLogin login)
    {
        try
        {
            return await EndAllAsync(login.UserID);
        }
        catch (Exception ex)
        {
            _log.LogError(ex, "[{Class}.{Method}] Logins of user {UserID} were ended before the password was saved, but not after.", _class, nameof(EndAllAgainAsync), login.UserID);
            return login;
        }
    }
}
