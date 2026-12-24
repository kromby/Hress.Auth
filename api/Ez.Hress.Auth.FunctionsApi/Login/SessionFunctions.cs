using Ez.Hress.Auth.UseCases;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Extensions.Logging;

namespace Ez.Hress.Auth.FunctionsApi.Login;

/// <summary>The auth app's login session, for its own pages.</summary>
public class SessionFunctions
{
    private const string _class = nameof(SessionFunctions);
    private readonly SessionInteractor _sessionInteractor;
    private readonly PublicSite _publicSite;
    private readonly ILogger<SessionFunctions> _log;

    public SessionFunctions(SessionInteractor sessionInteractor, PublicSite publicSite, ILogger<SessionFunctions> log)
    {
        _sessionInteractor = sessionInteractor;
        _publicSite = publicSite;
        _log = log;
    }

    /// <summary>204 when the browser has a valid session, otherwise 401. Says nothing about who is logged in, and other sites get 403 either way.</summary>
    [Function("session")]
    public IActionResult RunCheck([HttpTrigger(AuthorizationLevel.Anonymous, "get", Route = "session")] HttpRequest req)
    {
        RequestUtil.DisableCaching(req);

        if (!RequestUtil.IsOwnSiteOrNonBrowser(req, _publicSite))
        {
            _log.LogWarning("[{Class}.{Method}] Cross-site attempt from '{Origin}' refused.", _class, nameof(RunCheck), req.Headers.Origin.ToString());
            return new StatusCodeResult(StatusCodes.Status403Forbidden);
        }

        return _sessionInteractor.GetUserID(req.Cookies[LoginFunctions.SessionCookieName]) == null ? new UnauthorizedResult() : new NoContentResult();
    }

    /// <summary>
    /// Removes the session cookie, so the next login asks for the password. Called by the auth app's log-out page.
    /// Access tokens the apps already have stay valid until they expire.
    /// </summary>
    [Function("logout")]
    public IActionResult RunLogout([HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = "logout")] HttpRequest req)
    {
        RequestUtil.DisableCaching(req);

        if (!RequestUtil.IsOwnSiteOrNonBrowser(req, _publicSite))
        {
            _log.LogWarning("[{Class}.{Method}] Cross-site attempt from '{Origin}' refused.", _class, nameof(RunLogout), req.Headers.Origin.ToString());
            return new StatusCodeResult(StatusCodes.Status403Forbidden);
        }

        // Same attributes as when it was set: browsers ignore a __Host- cookie without Secure and Path=/.
        req.HttpContext.Response.Cookies.Delete(LoginFunctions.SessionCookieName, new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Lax,
            Path = "/",
        });
        return new NoContentResult();
    }
}
