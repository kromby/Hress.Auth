using Ez.Hress.Auth.Entities;
using Ez.Hress.Auth.FunctionsApi;
using Ez.Hress.Auth.FunctionsApi.Password;
using Ez.Hress.Auth.UseCases;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Infrastructure;
using Microsoft.Extensions.Logging;
using Moq;
using System.Text;

namespace Ez.Hress.Auth.UnitTest.FunctionsApi;

public class PasswordResetFunctionsTests
{
    private static readonly PasswordResetRecipient User = new(220, "user", "user@example.com");

    private readonly Mock<IAuthenticationDataAccess> _dataAccess = new();
    private readonly Mock<IEmailSender> _email = new();
    private readonly NoWait _time = new();
    private readonly PasswordResetFunctions _functions;
    private string _link = string.Empty;

    public PasswordResetFunctionsTests()
    {
        _dataAccess.Setup(x => x.GetPasswordResetRecipients(It.IsAny<string>())).ReturnsAsync([User]);
        _dataAccess.Setup(x => x.GetPasswordResetRecipient(220)).ReturnsAsync(User);
        _dataAccess.Setup(x => x.ResetPassword(220, It.IsAny<string>())).ReturnsAsync(true);
        _email.SetupGet(x => x.IsSetUp).Returns(true);
        _email.Setup(x => x.SendPasswordResetAsync(User, It.IsAny<string>())).Callback((PasswordResetRecipient _, string link) => _link = link).Returns(Task.CompletedTask);
        var interactor = new PasswordResetInteractor(new AuthenticationInfo("token-key-token-key-token-key-0123456789", "issuer", "audience", "salt"),
            _dataAccess.Object, new InMemoryPasswordResets(), InMemoryPasswordAttempts.Interactor(), TestLogins.Interactor(), _email.Object, TimeProvider.System, Mock.Of<ILogger<PasswordResetInteractor>>());
        var clients = new OAuthClientRegistry([new OAuthClient("app", "App", ["https://app.example/callback"], [], ["https://app.example/profile"])]);
        _functions = new PasswordResetFunctions(interactor, clients, new PublicSite("https://auth.example"), _time, Mock.Of<ILogger<PasswordResetFunctions>>());
    }

    [Theory]
    [InlineData("app", "https://auth.example/reset?client_id=app&return_uri=https%3A%2F%2Fapp.example%2Fprofile#220.")]
    [InlineData("unknown", "https://auth.example/reset#220.")]
    [InlineData(null, "https://auth.example/reset#220.")]
    public async Task Forgot_SendsLinkToOwnSite_AndResetUsesIt(string? clientID, string expected)
    {
        AssertStatus(202, await _functions.RunForgot(Request($$"""{"user":"user","client_id":{{(clientID == null ? "null" : $"\"{clientID}\"")}}}""")));
        Assert.StartsWith(expected, _link);

        var body = $$"""{"code":"{{_link.Split('#')[1]}}","newPassword":"new password"}""";
        AssertStatus(204, await _functions.RunReset(Request(body)));

        var used = Assert.IsType<BadRequestObjectResult>(await _functions.RunReset(Request(body)));
        Assert.Equal(new ErrorResponse("invalid_code"), used.Value);
    }

    [Theory]
    [InlineData("user")]
    [InlineData("nobody")]
    public async Task Forgot_SameAnswerAndMinimumTime_WhetherOrNotTheUserExists(string user)
    {
        for (var i = 0; i < PasswordAttemptsInteractor.FreeAttempts; i++)
            AssertStatus(202, await _functions.RunForgot(Request($$"""{"user":"{{user}}"}""")));
        Assert.All(_time.Waits, wait => Assert.Equal(PasswordResetFunctions.MinimumTime, wait));
        Assert.Equal(PasswordAttemptsInteractor.FreeAttempts, _time.Waits.Count);

        var request = Request($$"""{"user":"{{user}}"}""");
        AssertStatus(429, await _functions.RunForgot(request));
        Assert.NotEmpty(request.HttpContext.Response.Headers.RetryAfter.ToString());
    }

    [Fact]
    public async Task ShortPassword_Returns400WithoutReason()
    {
        Assert.IsType<BadRequestResult>(await _functions.RunReset(Request("""{"code":"220.x","newPassword":"short"}""")));
    }

    [Fact]
    public async Task InvalidRequests_AreRefused()
    {
        foreach (var run in new Func<HttpRequest, Task<IActionResult>>[] { _functions.RunForgot, _functions.RunReset })
        {
            AssertStatus(403, await run(Request("{}", fetchSite: "cross-site")));
            AssertStatus(415, await run(Request("{}", contentType: "text/plain")));
            AssertStatus(400, await run(Request("not json")));
            AssertStatus(400, await run(Request("{}")));
        }
        _dataAccess.VerifyNoOtherCalls();
    }

    private static void AssertStatus(int expected, IActionResult result) => Assert.Equal(expected, Assert.IsAssignableFrom<IStatusCodeActionResult>(result).StatusCode);

    private static HttpRequest Request(string body, string fetchSite = "same-origin", string contentType = "application/json")
    {
        var request = new DefaultHttpContext().Request;
        request.Method = "POST";
        request.ContentType = contentType;
        request.Headers["Sec-Fetch-Site"] = fetchSite;
        request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
        return request;
    }

    /// <summary>Notes how long was waited for, but doesn't wait.</summary>
    private sealed class NoWait : TimeProvider
    {
        public List<TimeSpan> Waits { get; } = [];

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            Waits.Add(dueTime);
            return base.CreateTimer(callback, state, TimeSpan.Zero, period);
        }
    }
}
