using Ez.Hress.Auth.Entities;
using Ez.Hress.Auth.UseCases;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Extensions.Logging;
using System.Text.Json;

namespace Ez.Hress.Auth.FunctionsApi.Password;

/// <summary>Forgotten password. Called by the auth app's own pages only: same-origin, and no "options" trigger.</summary>
public class PasswordResetFunctions
{
    /// <summary>Error code in the 400 for a link that doesn't work, so the page can tell it from a password that is too short.</summary>
    internal const string InvalidCode = "invalid_code";

    /// <summary>Each answer takes at least this long. Otherwise a slower one would show that an email was sent, so the user exists.</summary>
    internal static readonly TimeSpan MinimumTime = TimeSpan.FromSeconds(3);

    private const string _class = nameof(PasswordResetFunctions);
    private readonly PasswordResetInteractor _passwordResetInteractor;
    private readonly OAuthClientRegistry _clients;
    private readonly PublicSite _publicSite;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger<PasswordResetFunctions> _log;

    public PasswordResetFunctions(PasswordResetInteractor passwordResetInteractor, OAuthClientRegistry clients, PublicSite publicSite, TimeProvider timeProvider, ILogger<PasswordResetFunctions> log)
    {
        _passwordResetInteractor = passwordResetInteractor;
        _clients = clients;
        _publicSite = publicSite;
        _timeProvider = timeProvider;
        _log = log;
    }

    /// <summary>Sends a password link by email. 202 whether or not the user exists or has an email address.</summary>
    [Function("passwordForgot")]
    public async Task<IActionResult> RunForgot([HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = "password/forgot")] HttpRequest req)
    {
        var (body, error) = await ReadAsync<ForgotPasswordBody>(req, nameof(RunForgot));
        if (error != null)
            return error;

        if (_publicSite.Origin.Length == 0)
            throw new InvalidOperationException("Ez.Hress.Auth.PublicOrigin is not set, so no link can be made.");

        var minimumTime = Task.Delay(MinimumTime, _timeProvider);
        try
        {
            await _passwordResetInteractor.RequestAsync(body?.User ?? string.Empty, code => CreateLink(code, body?.ClientID));
            await minimumTime;
            return new AcceptedResult();
        }
        catch (ArgumentException)
        {
            return new BadRequestResult();
        }
        catch (TooManyAttemptsException ex)
        {
            return RequestUtil.TooManyAttempts(req, ex);
        }
        catch (Exception ex)
        {
            _log.LogError(ex, "[{Class}.{Method}] Unhandled error", _class, nameof(RunForgot));
            throw;
        }
    }

    /// <summary>Sets a new password with the code from the link. Doesn't log the user in.</summary>
    [Function("passwordReset")]
    public async Task<IActionResult> RunReset([HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = "password/reset")] HttpRequest req)
    {
        var (body, error) = await ReadAsync<ResetPasswordBody>(req, nameof(RunReset));
        if (error != null)
            return error;

        try
        {
            await _passwordResetInteractor.ResetAsync(body?.Code ?? string.Empty, body?.NewPassword ?? string.Empty);
            return new NoContentResult();
        }
        catch (InvalidResetCodeException)
        {
            return new BadRequestObjectResult(new ErrorResponse(InvalidCode));
        }
        catch (ArgumentException)
        {
            return new BadRequestResult();
        }
        catch (Exception ex)
        {
            _log.LogError(ex, "[{Class}.{Method}] Unhandled error", _class, nameof(RunReset));
            throw;
        }
    }

    /// <summary>
    /// Built from our own setting, never from the request. The code comes after "#", which browsers don't send to servers,
    /// so it stays out of their logs. The address back to the app is one the app has registered.
    /// </summary>
    private string CreateLink(string code, string? clientID)
    {
        var client = _clients.Find(clientID);
        var returnUri = client?.ReturnUris.FirstOrDefault();
        var query = returnUri == null ? string.Empty : $"?client_id={Uri.EscapeDataString(client!.ClientID)}&return_uri={Uri.EscapeDataString(returnUri)}";
        return $"{_publicSite.Origin}/reset{query}#{code}";
    }

    private async Task<(T? Body, IActionResult? Error)> ReadAsync<T>(HttpRequest req, string method) where T : class
    {
        RequestUtil.DisableCaching(req);

        if (!RequestUtil.IsOwnSiteOrNonBrowser(req, _publicSite))
        {
            _log.LogWarning("[{Class}.{Method}] Cross-site attempt from '{Origin}' refused.", _class, method, req.Headers.Origin.ToString());
            return (null, new StatusCodeResult(StatusCodes.Status403Forbidden));
        }

        if (!req.HasJsonContentType())
            return (null, new StatusCodeResult(StatusCodes.Status415UnsupportedMediaType));

        try
        {
            return (await req.ReadFromJsonAsync<T>(), null);
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            return (null, new BadRequestResult());
        }
    }
}
