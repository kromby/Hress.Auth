using Ez.Hress.Auth.Entities;
using Ez.Hress.Auth.FunctionsApi;
using Ez.Hress.Auth.FunctionsApi.Password;
using Ez.Hress.Auth.Services;
using Ez.Hress.Auth.UseCases;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Infrastructure;
using Microsoft.Extensions.Logging;
using Moq;
using System.Text;

namespace Ez.Hress.Auth.UnitTest.FunctionsApi;

public class PasswordFunctionsTests
{
    private const string ValidBody = """{"password":"old password","newPassword":"new password"}""";

    private static readonly AuthenticationInfo Info = new("token-key-token-key-token-key-0123456789", "issuer", "audience", "salt");
    private static readonly string OldHash = PasswordHasher.Hash("old password", "salt");
    private static readonly string NewHash = PasswordHasher.Hash("new password", "salt");

    private readonly Mock<IAuthenticationDataAccess> _dataAccess = new();
    private readonly SessionInteractor _sessions = new(new SessionInfo("session-key-session-key-session-key-0123456789", "issuer", TimeSpan.FromDays(30)), Mock.Of<ILogger<SessionInteractor>>());
    private readonly PasswordFunctions _functions;

    public PasswordFunctionsTests()
    {
        _dataAccess.Setup(x => x.GetUserByID(220)).ReturnsAsync(new UserCredentials(220, "user", OldHash));
        _dataAccess.Setup(x => x.SavePassword(220, OldHash, NewHash)).ReturnsAsync(true);
        var interactor = new AuthenticationInteractor(Info,
            _dataAccess.Object, Mock.Of<IPasswordResetDataAccess>(), Mock.Of<ITokenIssuer>(), InMemoryPasswordAttempts.Interactor(), Mock.Of<ILogger<AuthenticationInteractor>>());
        _functions = new PasswordFunctions(interactor, _sessions, new PublicSite("https://auth.example"), Mock.Of<ILogger<PasswordFunctions>>());
    }

    [Fact]
    public async Task RunChange_CorrectPassword_SavesNewHash()
    {
        var request = Request(ValidBody);

        Assert.IsType<AcceptedResult>(await _functions.RunChange(request));

        _dataAccess.Verify(x => x.SavePassword(220, OldHash, NewHash), Times.Once);
        Assert.Equal("no-store", request.HttpContext.Response.Headers.CacheControl.ToString());
    }

    [Fact]
    public async Task RunChange_WrongCurrentPassword_Returns401WithReason()
    {
        var result = await _functions.RunChange(Request("""{"password":"wrong","newPassword":"new password"}"""));
        Assert.Equal(new ErrorResponse("wrong_password"), Assert.IsType<UnauthorizedObjectResult>(result).Value);
        AssertNotSaved();
    }

    [Fact]
    public async Task RunChange_TooManyWrong_Returns429()
    {
        for (var i = 0; i < PasswordAttemptsInteractor.FreeAttempts; i++)
            AssertStatus(401, await _functions.RunChange(Request("""{"password":"wrong","newPassword":"new password"}""")));

        var request = Request(ValidBody);
        AssertStatus(429, await _functions.RunChange(request));
        Assert.InRange(int.Parse(request.HttpContext.Response.Headers.RetryAfter.ToString()), 1, 30);
        AssertNotSaved();
    }

    [Fact]
    public async Task RunChange_NotLoggedIn_Returns401WithoutReason()
    {
        foreach (var session in new[] { null, "forged" })
            Assert.IsType<UnauthorizedResult>(await _functions.RunChange(Request(ValidBody, session: session)));
        _dataAccess.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task RunChange_AccessTokenInsteadOfSession_Returns401()
    {
        var accessToken = new JwtTokenIssuer(Info).CreateAccessToken(220).Value;
        var inHeader = Request(ValidBody, session: null);
        inHeader.Headers["X-Custom-Authorization"] = "token " + accessToken;

        Assert.IsType<UnauthorizedResult>(await _functions.RunChange(inHeader));
        Assert.IsType<UnauthorizedResult>(await _functions.RunChange(Request(ValidBody, session: accessToken)));
        AssertNotSaved();
    }

    [Theory]
    [InlineData("""{"password":"old password","newPassword":""}""")]
    [InlineData("""{"password":"old password","newPassword":"         "}""")]
    [InlineData("""{"password":"old password","newPassword":"7 chars"}""")]
    [InlineData("""{"password":"old password"}""")]
    [InlineData("""{"newPassword":"new password"}""")]
    [InlineData("null")]
    [InlineData("not json")]
    public async Task RunChange_BadInput_Returns400(string body)
    {
        AssertStatus(400, await _functions.RunChange(Request(body)));
        AssertNotSaved();
    }

    [Fact]
    public async Task RunChange_NotJson_Returns415()
    {
        AssertStatus(415, await _functions.RunChange(Request(ValidBody, contentType: "text/plain")));
        AssertNotSaved();
    }

    [Fact]
    public async Task RunChange_FromOtherSite_Returns403()
    {
        var request = Request(ValidBody);
        request.Headers["Sec-Fetch-Site"] = "same-site";
        AssertStatus(403, await _functions.RunChange(request));
        _dataAccess.VerifyNoOtherCalls();
    }

    private HttpRequest Request(string body, string contentType = "application/json") => Request(body, _sessions.CreateSession(220), contentType);

    private static HttpRequest Request(string body, string? session, string contentType = "application/json")
    {
        var request = new DefaultHttpContext().Request;
        request.Method = "PUT";
        request.ContentType = contentType;
        request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
        if (session != null)
            request.Headers.Cookie = $"__Host-hress-session={session}";
        return request;
    }

    private void AssertNotSaved() => _dataAccess.Verify(x => x.SavePassword(It.IsAny<int>(), It.IsAny<string>(), It.IsAny<string>()), Times.Never);

    private static void AssertStatus(int expected, IActionResult result) =>
        Assert.Equal(expected, Assert.IsAssignableFrom<IStatusCodeActionResult>(result).StatusCode);
}
