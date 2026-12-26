using Ez.Hress.Auth.UseCases;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Extensions.Logging;
using System.Text.Json.Serialization;

namespace Ez.Hress.Auth.FunctionsApi.OAuth;

public class IntrospectFunctions
{
    private const string _class = nameof(IntrospectFunctions);
    private readonly UserLoginInteractor _userLogins;
    private readonly ILogger<IntrospectFunctions> _log;

    public IntrospectFunctions(UserLoginInteractor userLogins, ILogger<IntrospectFunctions> log)
    {
        _userLogins = userLogins;
        _log = log;
    }

    /// <summary>
    /// Tells an app's API whether an access token still works (RFC 7662): signed by us, not expired, and the login not ended.
    /// The RFC wants callers to identify themselves, so that nobody can fish for valid tokens. Ours are signed and can't be guessed,
    /// and the answer says nothing else, so that is left out. Server to server: no "options".
    /// </summary>
    [Function("introspect")]
    public async Task<IActionResult> RunIntrospect([HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = "introspect")] HttpRequest req)
    {
        RequestUtil.DisableCaching(req);

        if (!req.HasFormContentType)
            return new StatusCodeResult(StatusCodes.Status415UnsupportedMediaType);

        try
        {
            var form = await req.ReadFormAsync();
            var token = form["token"];
            return new OkObjectResult(new IntrospectResponse(token.Count == 1 && await _userLogins.CheckTokenAsync(token) != null));
        }
        catch (InvalidDataException)
        {
            return new BadRequestResult();
        }
        catch (Exception ex)
        {
            // An error, never "not active": the caller must be able to tell the two apart.
            _log.LogError(ex, "[{Class}.{Method}] Unhandled error", _class, nameof(RunIntrospect));
            throw;
        }
    }
}

public record IntrospectResponse([property: JsonPropertyName("active")] bool Active);
