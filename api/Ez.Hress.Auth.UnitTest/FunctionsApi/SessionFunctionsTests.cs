using Ez.Hress.Auth.Entities;
using Ez.Hress.Auth.FunctionsApi;
using Ez.Hress.Auth.FunctionsApi.Login;
using Ez.Hress.Auth.UseCases;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;
using Moq;

namespace Ez.Hress.Auth.UnitTest.FunctionsApi;

public class SessionFunctionsTests
{
    private readonly UserLoginInteractor _logins = TestLogins.Interactor();
    private readonly SessionInteractor _sessions;
    private readonly SessionFunctions _functions;

    public SessionFunctionsTests()
    {
        _sessions = TestLogins.Sessions(_logins);
        _functions = new SessionFunctions(_sessions, _logins, new PublicSite("https://auth.example"), Mock.Of<ILogger<SessionFunctions>>());
    }

    [Fact]
    public async Task RunCheck_ReportsWhetherThereIsASession()
    {
        Assert.IsType<NoContentResult>(await _functions.RunCheck(Request(_sessions.CreateSession(new UserLogin(220)))));
        Assert.IsType<UnauthorizedResult>(await _functions.RunCheck(Request("forged")));
        Assert.IsType<UnauthorizedResult>(await _functions.RunCheck(Request(null)));
    }

    [Fact]
    public async Task RunCheck_FromOtherSite_IsRefusedWithOrWithoutSession()
    {
        foreach (var session in new[] { _sessions.CreateSession(new UserLogin(220)), null })
        {
            var request = Request(session);
            request.Headers["Sec-Fetch-Site"] = "cross-site";
            Assert.Equal(403, Assert.IsType<StatusCodeResult>(await _functions.RunCheck(request)).StatusCode);
        }
    }

    [Fact]
    public async Task Responses_AreNotStored()
    {
        foreach (var run in new Func<HttpRequest, Task<IActionResult>>[] { _functions.RunCheck, _functions.RunLogoutAll, r => Task.FromResult(_functions.RunLogout(r)) })
        {
            var request = Request(null);
            await run(request);
            Assert.Equal("no-store", request.HttpContext.Response.Headers.CacheControl.ToString());
        }
    }

    [Fact]
    public async Task RunLogout_ReplacesSessionWithWorthlessCookie()
    {
        var request = Request(_sessions.CreateSession(new UserLogin(220)));

        Assert.IsType<NoContentResult>(_functions.RunLogout(request));

        var parts = Assert.Single(request.HttpContext.Response.Headers.SetCookie)!.ToLowerInvariant().Split("; ");
        // Not empty and not expired: Static Web Apps drops a cookie like that, and the session would survive.
        Assert.Equal("__host-hress-session=logged-out", parts[0]);
        Assert.Equal(["httponly", "max-age=60", "path=/", "samesite=lax", "secure"], parts.Skip(1).Order());
        Assert.IsType<UnauthorizedResult>(await _functions.RunCheck(Request("logged-out")));
    }

    [Fact]
    public void RunLogout_FromOtherSite_IsRefused()
    {
        var request = Request(_sessions.CreateSession(new UserLogin(220)));
        request.Headers["Sec-Fetch-Site"] = "cross-site";

        Assert.Equal(403, Assert.IsType<StatusCodeResult>(_functions.RunLogout(request)).StatusCode);
        Assert.Equal(0, request.HttpContext.Response.Headers.SetCookie.Count);
    }

    private static HttpRequest Request(string? session)
    {
        var request = new DefaultHttpContext().Request;
        if (session != null)
            request.Headers.Cookie = $"__Host-hress-session={session}";
        return request;
    }
}
