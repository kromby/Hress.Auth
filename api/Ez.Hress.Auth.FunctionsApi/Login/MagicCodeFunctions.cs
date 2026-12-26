using Ez.Hress.Auth.UseCases;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Extensions.Logging;

namespace Ez.Hress.Auth.FunctionsApi.Login;

public class MagicCodeFunctions
{
    private const string _class = nameof(MagicCodeFunctions);
    private readonly AuthenticationInteractor _authenticationInteractor;
    private readonly UserLoginInteractor _userLogins;
    private readonly ILogger<MagicCodeFunctions> _log;

    public MagicCodeFunctions(AuthenticationInteractor authenticationInteractor, UserLoginInteractor userLogins, ILogger<MagicCodeFunctions> log)
    {
        _authenticationInteractor = authenticationInteractor;
        _userLogins = userLogins;
        _log = log;
    }

    /// <summary>
    /// Legacy: creates a magic code, valid for 60 seconds, that logs the user in on the old site (Hress.Org SPA → old site hand-over).
    /// The old site does not mark codes as used.
    /// Called cross-site by the Hress.Org SPA with its access token, so it accepts "options" for the CORS preflight.
    /// </summary>
    [Function("authenticateMagic")]
    public async Task<IActionResult> RunCreate([HttpTrigger(AuthorizationLevel.Anonymous, "post", "options", Route = "authenticate/magic")] HttpRequest req)
    {
        const string method = nameof(RunCreate);
        RequestUtil.DisableCaching(req);

        var login = await _userLogins.CheckTokenAsync(RequestUtil.GetAccessToken(req));
        if (login == null)
        {
            _log.LogWarning("[{Class}.{Method}] No valid access token.", _class, method);
            return new UnauthorizedResult();
        }

        try
        {
            var code = await _authenticationInteractor.CreateMagicCodeAsync(login.UserID);
            // Again: if the login was ended just now, this code may have been saved after the unused ones were cancelled.
            return await _userLogins.CheckAsync(login) == null ? new UnauthorizedResult() : new OkObjectResult(code);
        }
        catch (Exception ex)
        {
            _log.LogError(ex, "[{Class}.{Method}] Unhandled error", _class, method);
            throw;
        }
    }
}
