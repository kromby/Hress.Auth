using Ez.Hress.Auth.Entities;
using Ez.Hress.Auth.FunctionsApi.Login;
using Ez.Hress.Auth.UseCases;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;
using Moq;

namespace Ez.Hress.Auth.UnitTest.FunctionsApi;

public class MagicCodeFunctionsTests
{
    private readonly Mock<IAuthenticationDataAccess> _dataAccess = new();
    private readonly MagicCodeFunctions _functions;

    public MagicCodeFunctionsTests()
    {
        var validator = new Mock<ITokenValidator>();
        validator.Setup(x => x.GetLogin("valid")).Returns(new UserLogin(220));
        var interactor = new AuthenticationInteractor(new AuthenticationInfo("token-key-token-key-token-key-0123456789", "issuer", "audience", "salt"),
            _dataAccess.Object, Mock.Of<IPasswordResetDataAccess>(), Mock.Of<ITokenIssuer>(), InMemoryPasswordAttempts.Interactor(), TestLogins.Interactor(), Mock.Of<ILogger<AuthenticationInteractor>>());
        _functions = new MagicCodeFunctions(interactor, TestLogins.Interactor(validator: validator.Object), Mock.Of<ILogger<MagicCodeFunctions>>());
    }

    [Theory]
    [InlineData("token valid")]
    [InlineData("Token valid")]
    public async Task RunCreate_ValidToken_ReturnsSavedCode(string header)
    {
        var request = Request(header);

        var result = Assert.IsType<OkObjectResult>(await _functions.RunCreate(request));

        var code = Assert.IsType<string>(result.Value);
        Assert.Matches("^[0-9a-f]{32}$", code);
        _dataAccess.Verify(x => x.SaveMagicCode(220, code, TimeSpan.FromSeconds(60)), Times.Once);
        Assert.Equal("no-store", request.HttpContext.Response.Headers.CacheControl.ToString());
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("token")]
    [InlineData("token ")]
    [InlineData("token invalid")]
    [InlineData("valid")]
    [InlineData("Bearer valid")]
    public async Task RunCreate_NoValidToken_Returns401(string? header)
    {
        Assert.IsType<UnauthorizedResult>(await _functions.RunCreate(Request(header)));
        _dataAccess.VerifyNoOtherCalls();
    }

    private static HttpRequest Request(string? header)
    {
        var request = new DefaultHttpContext().Request;
        if (header != null)
            request.Headers["X-Custom-Authorization"] = header;
        return request;
    }
}
