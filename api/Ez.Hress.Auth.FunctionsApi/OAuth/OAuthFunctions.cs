using Ez.Hress.Auth.Entities;
using Ez.Hress.Auth.FunctionsApi.Login;
using Ez.Hress.Auth.UseCases;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Primitives;

namespace Ez.Hress.Auth.FunctionsApi.OAuth;

public class OAuthFunctions
{
    internal const string LoginPage = "/login";
    private const string _class = nameof(OAuthFunctions);
    private readonly OAuthInteractor _oauthInteractor;
    private readonly SessionInteractor _sessionInteractor;
    private readonly ILogger<OAuthFunctions> _log;

    public OAuthFunctions(OAuthInteractor oauthInteractor, SessionInteractor sessionInteractor, ILogger<OAuthFunctions> log)
    {
        _oauthInteractor = oauthInteractor;
        _sessionInteractor = sessionInteractor;
        _log = log;
    }

    /// <summary>
    /// OAuth authorization endpoint. Apps send the browser here. With a valid session the browser goes straight back
    /// to the app with a code. Otherwise it goes to the login page, which returns here with the same query (#790).
    /// </summary>
    [Function("authorize")]
    public async Task<IActionResult> RunAuthorize([HttpTrigger(AuthorizationLevel.Anonymous, "get", Route = "authorize")] HttpRequest req)
    {
        RequestUtil.DisableCaching(req);
        // The globalHeaders in staticwebapp.config.json don't apply to API responses.
        var headers = req.HttpContext.Response.Headers;
        headers["Referrer-Policy"] = "no-referrer";
        headers.XFrameOptions = "DENY";
        headers.ContentSecurityPolicy = "default-src 'none'; frame-ancestors 'none'";
        headers.XContentTypeOptions = "nosniff";

        var query = req.Query;
        var request = new AuthorizeRequest(
            Single(query["response_type"]),
            Single(query["client_id"]),
            Single(query["redirect_uri"]),
            Single(query["state"]),
            Single(query["code_challenge"]),
            Single(query["code_challenge_method"]));

        var result = await _oauthInteractor.AuthorizeAsync(request, _sessionInteractor.GetUserID(req.Cookies[LoginFunctions.SessionCookieName]));

        return result.Outcome switch
        {
            AuthorizeOutcome.Redirect => new RedirectResult(result.Location!),
            AuthorizeOutcome.LoginRequired => new RedirectResult(LoginPage + req.QueryString.Value),
            _ => new ContentResult
            {
                StatusCode = StatusCodes.Status400BadRequest,
                ContentType = "text/plain; charset=utf-8",
                Content = "Innskráningarbeiðnin er ekki gild. Farðu aftur á síðuna sem þú komst frá og reyndu aftur.",
            },
        };
    }

    /// <summary>
    /// OAuth token endpoint: exchanges a one-use code and its PKCE verifier for an access token.
    /// Called from the browser by apps on other sites, so it accepts "options" for the CORS preflight.
    /// </summary>
    [Function("token")]
    public async Task<IActionResult> RunToken([HttpTrigger(AuthorizationLevel.Anonymous, "post", "options", Route = "token")] HttpRequest req)
    {
        const string method = nameof(RunToken);
        RequestUtil.DisableCaching(req);

        try
        {
            var form = await ReadFormAsync(req);
            var token = await _oauthInteractor.RedeemCodeAsync(new TokenRequest(
                Single(form["grant_type"]),
                Single(form["code"]),
                Single(form["redirect_uri"]),
                Single(form["client_id"]),
                Single(form["code_verifier"])));

            return new OkObjectResult(new TokenResponse(token.Value, "Bearer", (int)token.Lifetime.TotalSeconds));
        }
        catch (OAuthException ex)
        {
            _log.LogWarning("[{Class}.{Method}] Refused with '{Error}': {Reason}", _class, method, ex.Error, ex.Message);
            return new BadRequestObjectResult(new TokenErrorResponse(ex.Error));
        }
    }

    private static async Task<IFormCollection> ReadFormAsync(HttpRequest req)
    {
        const string formType = "application/x-www-form-urlencoded";
        if (!(req.ContentType ?? string.Empty).Split(';')[0].Trim().Equals(formType, StringComparison.OrdinalIgnoreCase))
            throw new OAuthException(OAuthException.InvalidRequest, "Body is not form-encoded.");

        try
        {
            return await req.ReadFormAsync();
        }
        catch (Exception ex) when (ex is InvalidDataException or InvalidOperationException)
        {
            throw new OAuthException(OAuthException.InvalidRequest, "Body can't be read.");
        }
    }

    /// <summary>OAuth parameters must not be repeated (RFC 6749 §3.1). A repeated one counts as missing.</summary>
    private static string? Single(StringValues values) => values.Count == 1 ? values[0] : null;
}
