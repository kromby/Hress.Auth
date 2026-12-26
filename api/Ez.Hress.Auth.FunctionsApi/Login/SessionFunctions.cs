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
    private readonly UserLoginInteractor _userLogins;
    private readonly PublicSite _publicSite;
    private readonly ILogger<SessionFunctions> _log;

    public SessionFunctions(SessionInteractor sessionInteractor, UserLoginInteractor userLogins, PublicSite publicSite, ILogger<SessionFunctions> log)
    {
        _sessionInteractor = sessionInteractor;
        _userLogins = userLogins;
        _publicSite = publicSite;
        _log = log;
    }

    /// <summary>204 when the browser has a valid session, otherwise 401. Says nothing about who is logged in, and other sites get 403 either way.</summary>
    [Function("session")]
    public async Task<IActionResult> RunCheck([HttpTrigger(AuthorizationLevel.Anonymous, "get", Route = "session")] HttpRequest req)
    {
        RequestUtil.DisableCaching(req);

        if (!RequestUtil.IsOwnSiteOrNonBrowser(req, _publicSite))
        {
            _log.LogWarning("[{Class}.{Method}] Cross-site attempt from '{Origin}' refused.", _class, nameof(RunCheck), req.Headers.Origin.ToString());
            return new StatusCodeResult(StatusCodes.Status403Forbidden);
        }

        return await _sessionInteractor.GetLoginAsync(SessionCookie.Get(req)) == null ? new UnauthorizedResult() : new NoContentResult();
    }

    /// <summary>
    /// Ends the session in this browser, so the next login asks for the password. Called by the auth app's log-out page.
    /// Other browsers, and access tokens the apps already have, are not affected. <see cref="RunLogoutAll"/> ends those too.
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

        SessionCookie.End(req);
        return new NoContentResult();
    }

    /// <summary>
    /// Ends all the user's logins: in every browser, and the access tokens in every app that asks <see cref="OAuth.IntrospectFunctions"/>.
    /// 401 without a session. Only behind a button on our own page, never by opening a link.
    /// </summary>
    [Function("logoutAll")]
    public async Task<IActionResult> RunLogoutAll([HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = "logout/all")] HttpRequest req)
    {
        const string method = nameof(RunLogoutAll);
        RequestUtil.DisableCaching(req);

        if (!RequestUtil.IsOwnSiteOrNonBrowser(req, _publicSite))
        {
            _log.LogWarning("[{Class}.{Method}] Cross-site attempt from '{Origin}' refused.", _class, method, req.Headers.Origin.ToString());
            return new StatusCodeResult(StatusCodes.Status403Forbidden);
        }

        try
        {
            var login = await _sessionInteractor.GetLoginAsync(SessionCookie.Get(req));
            if (login == null)
                return new UnauthorizedResult();

            await _userLogins.EndAllAsync(login.UserID);
        }
        catch (Exception ex)
        {
            _log.LogError(ex, "[{Class}.{Method}] Unhandled error", _class, method);
            throw;
        }

        SessionCookie.End(req);
        return new NoContentResult();
    }
}
