using Ez.Hress.Auth.Entities;
using Ez.Hress.Auth.FunctionsApi;
using Ez.Hress.Auth.FunctionsApi.OAuth;
using Ez.Hress.Auth.UseCases;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;
using Moq;
using System.Text;

namespace Ez.Hress.Auth.UnitTest.FunctionsApi;

public class OAuthFunctionsTests
{
    private const string Verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private const string Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    private const string Query = "?response_type=code&client_id=app&redirect_uri=https%3A%2F%2Fa.example%2Fcb&state=s&code_challenge=" + Challenge + "&code_challenge_method=S256";
    private const string Form = "grant_type=authorization_code&code=c&client_id=app&redirect_uri=https%3A%2F%2Fa.example%2Fcb&code_verifier=" + Verifier;

    private readonly Mock<IAuthorizationCodeDataAccess> _codes = new();
    private readonly SessionInteractor _sessions = new(new SessionInfo("session-key-session-key-session-key-0123456789", "issuer", TimeSpan.FromDays(30)), Mock.Of<ILogger<SessionInteractor>>());
    private readonly OAuthFunctions _functions;

    public OAuthFunctionsTests()
    {
        var issuer = new Mock<ITokenIssuer>();
        issuer.Setup(x => x.CreateAccessToken(220)).Returns(new AccessToken("jwt", TimeSpan.FromDays(7)));
        _codes.Setup(x => x.TakeAuthorizationCode(It.IsAny<string>()))
            .ReturnsAsync(new AuthorizationCode("app", "https://a.example/cb", Challenge, 220, DateTimeOffset.UtcNow.AddMinutes(1)));
        var registry = new OAuthClientRegistry([new OAuthClient("app", "App", ["https://a.example/cb"], ["https://a.example/"], ["https://a.example/profile"])]);
        _functions = new OAuthFunctions(
            new OAuthInteractor(registry, _codes.Object, issuer.Object, TimeProvider.System, Mock.Of<ILogger<OAuthInteractor>>()),
            _sessions, Mock.Of<ILogger<OAuthFunctions>>());
    }

    [Fact]
    public async Task RunAuthorize_WithSession_RedirectsToAppWithCode()
    {
        var request = Authorize(Query, _sessions.CreateSession(220));

        var result = Assert.IsType<RedirectResult>(await _functions.RunAuthorize(request));

        Assert.StartsWith("https://a.example/cb?code=", result.Url);
        Assert.False(result.Permanent);
        Assert.Equal("no-store", request.HttpContext.Response.Headers.CacheControl.ToString());
        Assert.Equal("no-referrer", request.HttpContext.Response.Headers["Referrer-Policy"].ToString());
        Assert.Equal("DENY", request.HttpContext.Response.Headers.XFrameOptions.ToString());
        Assert.Contains("frame-ancestors 'none'", request.HttpContext.Response.Headers.ContentSecurityPolicy.ToString());
        Assert.Equal("nosniff", request.HttpContext.Response.Headers.XContentTypeOptions.ToString());
    }

    [Theory]
    [InlineData(null)]
    [InlineData("forged")]
    public async Task RunAuthorize_WithoutValidSession_GoesToLoginWithSameQuery(string? session)
    {
        var result = Assert.IsType<RedirectResult>(await _functions.RunAuthorize(Authorize(Query, session)));
        Assert.Equal("/login" + Query, result.Url);
    }

    [Theory]
    [InlineData("")]
    [InlineData("?client_id=unknown&redirect_uri=https%3A%2F%2Fevil.example")]
    // Repeated: neither value may be used.
    [InlineData(Query + "&redirect_uri=https%3A%2F%2Fevil.example")]
    public async Task RunAuthorize_UnknownClientOrRedirectUri_Returns400(string query)
    {
        var result = Assert.IsType<ContentResult>(await _functions.RunAuthorize(Authorize(query, _sessions.CreateSession(220))));
        Assert.Equal(400, result.StatusCode);
    }

    [Theory]
    [InlineData("https://a.example/")]
    [InlineData("https://a.example/profile")]
    public void RunReturn_RegisteredAddress_Redirects(string uri)
    {
        var request = Authorize("?client_id=app&return_uri=" + Uri.EscapeDataString(uri), null);

        var result = Assert.IsType<RedirectResult>(_functions.RunReturn(request));

        Assert.Equal(uri, result.Url);
        Assert.False(result.Permanent);
        Assert.Equal("no-store", request.HttpContext.Response.Headers.CacheControl.ToString());
        Assert.Equal("no-referrer", request.HttpContext.Response.Headers["Referrer-Policy"].ToString());
    }

    [Theory]
    [InlineData("")]
    [InlineData("?client_id=app&return_uri=https%3A%2F%2Fevil.example%2F")]
    [InlineData("?client_id=app&return_uri=https%3A%2F%2Fa.example%2F&return_uri=https%3A%2F%2Fevil.example%2F")]
    public void RunReturn_OtherAddress_ShowsErrorPageWithoutTheAddress(string query)
    {
        var result = Assert.IsType<ContentResult>(_functions.RunReturn(Authorize(query, null)));
        Assert.Equal(400, result.StatusCode);
        Assert.Equal("text/html; charset=utf-8", result.ContentType);
        Assert.DoesNotContain("example", result.Content);
    }

    [Fact]
    public async Task RunToken_ValidCode_ReturnsToken()
    {
        var request = Token(Form);

        var result = Assert.IsType<OkObjectResult>(await _functions.RunToken(request));

        Assert.Equal(new TokenResponse("jwt", "Bearer", 604800), result.Value);
        Assert.Equal("no-store", request.HttpContext.Response.Headers.CacheControl.ToString());
    }

    [Theory]
    [InlineData("", "invalid_request")]
    [InlineData(Form + "&code=again", "invalid_request")]
    [InlineData("grant_type=password&username=u&password=p", "unsupported_grant_type")]
    public async Task RunToken_BadForm_ReturnsOAuthError(string form, string expected)
    {
        await AssertError(expected, Token(form));
    }

    [Theory]
    [InlineData("application/json")]
    [InlineData("application/x-www-form-urlencodedx")]
    [InlineData("application/x-www-form-urlencoded; ;")]
    [InlineData("application/x-www-form-urlencoded; charset=\"unterminated")]
    [InlineData(null)]
    public async Task RunToken_NotAForm_ReturnsInvalidRequest(string? contentType)
    {
        await AssertError("invalid_request", Token(Form, contentType));
        _codes.VerifyNoOtherCalls();
    }

    private async Task AssertError(string expected, HttpRequest request)
    {
        var result = Assert.IsType<BadRequestObjectResult>(await _functions.RunToken(request));
        Assert.Equal(new ErrorResponse(expected), result.Value);
    }

    private static HttpRequest Authorize(string query, string? session)
    {
        var request = new DefaultHttpContext().Request;
        request.QueryString = new QueryString(query);
        if (session != null)
            request.Headers.Cookie = $"__Host-hress-session={session}";
        return request;
    }

    private static HttpRequest Token(string form, string? contentType = "application/x-www-form-urlencoded; charset=UTF-8")
    {
        var request = new DefaultHttpContext().Request;
        request.Method = "POST";
        request.ContentType = contentType;
        request.Body = new MemoryStream(Encoding.UTF8.GetBytes(form));
        return request;
    }
}
