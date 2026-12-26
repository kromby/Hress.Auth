using Ez.Hress.Auth.Entities;
using Ez.Hress.Auth.FunctionsApi.Login;
using Ez.Hress.Auth.UseCases;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Extensions.Logging;
using System.Text.Json;

namespace Ez.Hress.Auth.FunctionsApi.Password;

public class PasswordFunctions
{
    /// <summary>Error code in the 401 for a wrong current password, so the page can tell it from an expired session.</summary>
    internal const string WrongPassword = "wrong_password";

    private const string _class = nameof(PasswordFunctions);
    private readonly AuthenticationInteractor _authenticationInteractor;
    private readonly SessionInteractor _sessionInteractor;
    private readonly PublicSite _publicSite;
    private readonly ILogger<PasswordFunctions> _log;

    public PasswordFunctions(AuthenticationInteractor authenticationInteractor, SessionInteractor sessionInteractor, PublicSite publicSite, ILogger<PasswordFunctions> log)
    {
        _authenticationInteractor = authenticationInteractor;
        _sessionInteractor = sessionInteractor;
        _publicSite = publicSite;
        _log = log;
    }

    /// <summary>
    /// Changes the logged-in user's password and logs the user out everywhere else. Called by the auth app's own change-password page (#790) with its session cookie.
    /// Same-origin only, and no "options" trigger. Apps can't change passwords with an access token.
    /// </summary>
    [Function("password")]
    public async Task<IActionResult> RunChange([HttpTrigger(AuthorizationLevel.Anonymous, "put", Route = "password")] HttpRequest req)
    {
        const string method = nameof(RunChange);
        RequestUtil.DisableCaching(req);

        if (!RequestUtil.IsOwnSiteOrNonBrowser(req, _publicSite))
        {
            _log.LogWarning("[{Class}.{Method}] Cross-site attempt from '{Origin}' refused.", _class, method, req.Headers.Origin.ToString());
            return new StatusCodeResult(StatusCodes.Status403Forbidden);
        }

        var login = await _sessionInteractor.GetLoginAsync(SessionCookie.Get(req));
        if (login == null)
            return new UnauthorizedResult();

        if (!req.HasJsonContentType())
            return new StatusCodeResult(StatusCodes.Status415UnsupportedMediaType);

        ChangePasswordBody? body;
        try
        {
            body = await req.ReadFromJsonAsync<ChangePasswordBody>();
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            return new BadRequestResult();
        }

        try
        {
            var newLogin = await _authenticationInteractor.ChangePasswordAsync(login.UserID, body?.Password ?? string.Empty, body?.NewPassword ?? string.Empty);
            SessionCookie.Set(req, _sessionInteractor.CreateSession(newLogin), _sessionInteractor.Lifetime);
            return new AcceptedResult();
        }
        catch (ArgumentException)
        {
            return new BadRequestObjectResult($"Current password and a new password of at least {AuthenticationInteractor.MinimumPasswordLength} characters are required.");
        }
        catch (TooManyAttemptsException ex)
        {
            return RequestUtil.TooManyAttempts(req, ex);
        }
        catch (UnauthorizedAccessException)
        {
            return new UnauthorizedObjectResult(new ErrorResponse(WrongPassword));
        }
        catch (Exception ex)
        {
            _log.LogError(ex, "[{Class}.{Method}] Unhandled error", _class, method);
            throw;
        }
    }
}
