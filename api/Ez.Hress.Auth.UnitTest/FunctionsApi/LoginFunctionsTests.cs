using Ez.Hress.Auth.Entities;
using Ez.Hress.Auth.FunctionsApi;
using Ez.Hress.Auth.FunctionsApi.Login;
using Ez.Hress.Auth.Services;
using Ez.Hress.Auth.UseCases;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Infrastructure;
using Microsoft.Extensions.Logging;
using Moq;
using System.Text;

namespace Ez.Hress.Auth.UnitTest.FunctionsApi;

public class LoginFunctionsTests
{
    private const string Key = "token-key-token-key-token-key-token-key-0123456789";
    private const string ValidLogin = """{"username":"user","password":"password"}""";

    private readonly Mock<IAuthenticationDataAccess> _dataAccess = new();
    private readonly SessionInteractor _sessions = TestLogins.Sessions();
    private readonly LoginFunctions _functions;

    public LoginFunctionsTests()
    {
        _dataAccess.Setup(x => x.GetUserByUsername("user")).ReturnsAsync(new UserCredentials(220, "user", PasswordHasher.Hash("password", "salt")));
        _dataAccess.Setup(x => x.GetUserByID(220)).ReturnsAsync(new UserCredentials(220, "user", PasswordHasher.Hash("password", "salt")));
        _dataAccess.Setup(x => x.RedeemMagicCode("code")).ReturnsAsync(220);
        var info = new AuthenticationInfo(Key, "issuer", "audience", "salt");
        var authentication = new AuthenticationInteractor(info, _dataAccess.Object, Mock.Of<IPasswordResetDataAccess>(), new JwtTokenIssuer(info), InMemoryPasswordAttempts.Interactor(), TestLogins.Interactor(), Mock.Of<ILogger<AuthenticationInteractor>>());
        _functions = new LoginFunctions(authentication, _sessions, new PublicSite("https://auth.example"), Mock.Of<ILogger<LoginFunctions>>());
    }

    [Fact]
    public async Task RunLogin_CorrectPassword_SetsSessionCookieAndReturnsNoToken()
    {
        var request = Request(ValidLogin);

        var result = await _functions.RunLogin(request);

        Assert.IsType<NoContentResult>(result);
        AssertNotCacheable(request);
        var parts = Assert.Single(request.HttpContext.Response.Headers.SetCookie)!.Split("; ");
        Assert.StartsWith("__Host-hress-session=", parts[0]);
        Assert.Equal(new UserLogin(220), await _sessions.GetLoginAsync(parts[0].Split('=', 2)[1]));
        // A __Host- cookie must be Secure, have Path=/ and no Domain, or browsers refuse it.
        Assert.Equal(["httponly", "max-age=2592000", "path=/", "samesite=lax", "secure"], parts.Skip(1).Select(p => p.ToLowerInvariant()).Order());
    }

    [Theory]
    [InlineData("""{"username":"user","password":"wrong"}""", 401)]
    [InlineData("""{"username":"nobody","password":"password"}""", 401)]
    [InlineData("""{"username":"user"}""", 400)]
    [InlineData("null", 400)]
    [InlineData("not json", 400)]
    [InlineData("", 400)]
    public async Task RunLogin_BadLogin_ReturnsErrorWithoutCookie(string body, int expectedStatus)
    {
        var request = Request(body);
        AssertStatus(expectedStatus, await _functions.RunLogin(request));
        Assert.Equal(0, request.HttpContext.Response.Headers.SetCookie.Count);
        AssertNotCacheable(request);
    }

    [Fact]
    public async Task RunLogin_TooManyWrong_Returns429ForExistingAndUnknownUsers()
    {
        foreach (var user in new[] { "user", "nobody" })
        {
            var body = $$"""{"username":"{{user}}","password":"wrong"}""";
            for (var i = 0; i < PasswordAttemptsInteractor.FreeAttempts; i++)
                AssertStatus(401, await _functions.RunLogin(Request(body)));

            var request = Request(body);
            AssertStatus(429, await _functions.RunLogin(request));
            Assert.InRange(int.Parse(request.HttpContext.Response.Headers.RetryAfter.ToString()), 1, 30);
            Assert.Equal(0, request.HttpContext.Response.Headers.SetCookie.Count);
            AssertNotCacheable(request);
        }
    }

    [Theory]
    [InlineData("application/json; charset=utf-8", 204)]
    [InlineData("application/json; charset=invalid", 400)]
    [InlineData("application/jsonx", 415)]
    [InlineData("application/x-www-form-urlencoded", 415)]
    [InlineData("text/plain", 415)]
    [InlineData(null, 415)]
    public async Task RunLogin_ContentType(string? contentType, int expectedStatus)
    {
        AssertStatus(expectedStatus, await _functions.RunLogin(Request(ValidLogin, contentType)));
    }

    [Fact]
    public async Task RunLogin_FromOtherSite_IsRefusedBeforeCheckingPassword()
    {
        var request = Request(ValidLogin);
        request.Headers.Origin = "https://www.hress.org";

        AssertStatus(403, await _functions.RunLogin(request));
        _dataAccess.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task RunAuthenticate_ValidCode_ReturnsToken()
    {
        var request = Request("""{"code":"code"}""");

        var result = Assert.IsType<OkObjectResult>(await _functions.RunAuthenticate(request));

        Assert.Equal(3, Assert.IsType<string>(result.Value).Split('.').Length);
        Assert.Equal(0, request.HttpContext.Response.Headers.SetCookie.Count);
        AssertNotCacheable(request);
    }

    [Theory]
    [InlineData("""{"code":"used"}""", 401)]
    [InlineData("""{"code":""}""", 401)]
    [InlineData(ValidLogin, 401)]
    [InlineData("not json", 400)]
    public async Task RunAuthenticate_BadCode_ReturnsError(string body, int expectedStatus)
    {
        AssertStatus(expectedStatus, await _functions.RunAuthenticate(Request(body)));
    }

    private static HttpRequest Request(string body, string? contentType = "application/json")
    {
        var request = new DefaultHttpContext().Request;
        request.Method = "POST";
        request.ContentType = contentType;
        request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
        return request;
    }

    private static void AssertStatus(int expected, IActionResult result) =>
        Assert.Equal(expected, Assert.IsAssignableFrom<IStatusCodeActionResult>(result).StatusCode);

    private static void AssertNotCacheable(HttpRequest request) =>
        Assert.Equal("no-store", request.HttpContext.Response.Headers.CacheControl.ToString());
}
