using Ez.Hress.Auth.Entities;
using Ez.Hress.Auth.FunctionsApi;
using Ez.Hress.Auth.FunctionsApi.Login;
using Ez.Hress.Auth.FunctionsApi.OAuth;
using Ez.Hress.Auth.FunctionsApi.Password;
using Ez.Hress.Auth.Services;
using Ez.Hress.Auth.UseCases;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;
using Moq;
using System.Text;

namespace Ez.Hress.Auth.UnitTest.FunctionsApi;

/// <summary>The endpoints together, with real sessions and tokens. Only the storage is replaced.</summary>
public class LogoutEverywhereTests
{
    private const string Verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private const string AuthorizeQuery = "?response_type=code&client_id=app&redirect_uri=https%3A%2F%2Fa.example%2Fcb&state=s&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256";

    private readonly Dictionary<int, UserCredentials> _users = new()
    {
        [220] = new(220, "user", PasswordHasher.Hash("old password", "salt")),
        [221] = new(221, "other", PasswordHasher.Hash("old password", "salt")),
    };
    private readonly Mock<IAuthenticationDataAccess> _dataAccess = new();
    private readonly Dictionary<string, int> _magicCodes = [];
    private readonly InMemoryLoginStamps _stamps = new();
    private readonly LoginFunctions _login;
    private readonly SessionFunctions _session;
    private readonly PasswordFunctions _password;
    private readonly OAuthFunctions _oauth;
    private readonly IntrospectFunctions _introspect;
    private readonly MagicCodeFunctions _magic;
    private readonly PasswordResetInteractor _reset;
    private string _resetCode = string.Empty;

    public LogoutEverywhereTests()
    {
        _dataAccess.Setup(x => x.GetUserByUsername(It.IsAny<string>())).ReturnsAsync((string name) => _users.Values.FirstOrDefault(u => u.Username == name));
        _dataAccess.Setup(x => x.GetUserByID(It.IsAny<int>())).ReturnsAsync((int id) => _users.GetValueOrDefault(id));
        _dataAccess.Setup(x => x.SavePassword(It.IsAny<int>(), It.IsAny<string>(), It.IsAny<string>())).ReturnsAsync((int id, string _, string hash) => Save(id, hash));
        _dataAccess.Setup(x => x.ResetPassword(It.IsAny<int>(), It.IsAny<string>())).ReturnsAsync((int id, string hash) => Save(id, hash));
        _dataAccess.Setup(x => x.SaveMagicCode(It.IsAny<int>(), It.IsAny<string>(), It.IsAny<TimeSpan>())).Callback((int id, string code, TimeSpan _) => _magicCodes[code] = id).Returns(Task.CompletedTask);
        _dataAccess.Setup(x => x.RedeemMagicCode(It.IsAny<string>())).ReturnsAsync((string code) => _magicCodes.Remove(code, out var id) ? id : 0);
        _dataAccess.Setup(x => x.CancelMagicCodes(It.IsAny<int>())).Callback((int id) => { foreach (var code in _magicCodes.Where(c => c.Value == id).ToList()) _magicCodes.Remove(code.Key); }).Returns(Task.CompletedTask);
        var recipient = new PasswordResetRecipient(220, "user", "user@example.com");
        _dataAccess.Setup(x => x.GetPasswordResetRecipients("user")).ReturnsAsync([recipient]);
        _dataAccess.Setup(x => x.GetPasswordResetRecipient(220)).ReturnsAsync(recipient);
        var email = new Mock<IEmailSender>();
        email.SetupGet(x => x.IsSetUp).Returns(true);

        var info = new AuthenticationInfo("token-key-token-key-token-key-0123456789", "issuer", "audience", "salt");
        var issuer = new JwtTokenIssuer(info);
        var logins = TestLogins.Interactor(_stamps, _dataAccess.Object, new JwtTokenValidator(info, Mock.Of<ILogger<JwtTokenValidator>>()));
        var sessions = TestLogins.Sessions(logins);
        var links = new InMemoryPasswordResets();
        var attempts = InMemoryPasswordAttempts.Interactor();
        var authentication = new AuthenticationInteractor(info, _dataAccess.Object, links, issuer, attempts, logins, Mock.Of<ILogger<AuthenticationInteractor>>());
        var site = new PublicSite("https://auth.example");
        var codes = new Dictionary<string, AuthorizationCode>();
        var codeAccess = new Mock<IAuthorizationCodeDataAccess>();
        codeAccess.Setup(x => x.SaveAuthorizationCode(It.IsAny<string>(), It.IsAny<AuthorizationCode>())).Callback(codes.Add).Returns(Task.CompletedTask);
        codeAccess.Setup(x => x.TakeAuthorizationCode(It.IsAny<string>())).ReturnsAsync((string hash) => codes.Remove(hash, out var code) ? code : null);
        var oauth = new OAuthInteractor(new OAuthClientRegistry([new OAuthClient("app", "App", ["https://a.example/cb"], [])]), codeAccess.Object, issuer, logins, TimeProvider.System, Mock.Of<ILogger<OAuthInteractor>>());

        _login = new LoginFunctions(authentication, sessions, site, Mock.Of<ILogger<LoginFunctions>>());
        _session = new SessionFunctions(sessions, logins, site, Mock.Of<ILogger<SessionFunctions>>());
        _password = new PasswordFunctions(authentication, sessions, site, Mock.Of<ILogger<PasswordFunctions>>());
        _oauth = new OAuthFunctions(oauth, sessions, Mock.Of<ILogger<OAuthFunctions>>());
        _introspect = new IntrospectFunctions(logins, Mock.Of<ILogger<IntrospectFunctions>>());
        _magic = new MagicCodeFunctions(authentication, logins, Mock.Of<ILogger<MagicCodeFunctions>>());
        _reset = new PasswordResetInteractor(info, _dataAccess.Object, links, attempts, logins, email.Object, TimeProvider.System, Mock.Of<ILogger<PasswordResetInteractor>>());
    }

    [Fact]
    public async Task LogoutAll_EndsBothBrowsersTheirTokensAndUnusedCodes_ButNotOtherUsers()
    {
        var (laptop, phone, other) = (await LoginAsync(), await LoginAsync(), await LoginAsync("other"));
        var (laptopToken, phoneToken, otherToken) = (await TokenAsync(laptop), await TokenAsync(phone), await TokenAsync(other));
        var unusedCode = await CodeAsync(phone);
        await AssertWorksAsync(laptop, laptopToken);
        await AssertWorksAsync(phone, phoneToken);

        var request = Request(session: laptop);
        Assert.IsType<NoContentResult>(await _session.RunLogoutAll(request));

        Assert.Equal("logged-out", NewSession(request));
        await AssertEndedAsync(laptop, laptopToken);
        await AssertEndedAsync(phone, phoneToken);
        Assert.IsType<BadRequestObjectResult>(await RedeemAsync(unusedCode));
        await AssertWorksAsync(other, otherToken);
    }

    [Fact]
    public async Task LogoutAll_LoggingInAgainStraightAway_Works_AlsoSeveralTimes()
    {
        for (var i = 0; i < 3; i++)
        {
            var session = await LoginAsync();
            await AssertWorksAsync(session, await TokenAsync(session));
            await _session.RunLogoutAll(Request(session: session));
            Assert.Null(await CodeAsync(session));
        }
    }

    [Fact]
    public async Task LogoutAll_WithoutSessionOrFromOtherSite_DoesNothing()
    {
        var session = await LoginAsync();
        foreach (var bad in new[] { null, "forged", "logged-out" })
            Assert.IsType<UnauthorizedResult>(await _session.RunLogoutAll(Request(session: bad)));

        var crossSite = Request(session: session);
        crossSite.Headers["Sec-Fetch-Site"] = "cross-site";
        Assert.Equal(403, Assert.IsType<StatusCodeResult>(await _session.RunLogoutAll(crossSite)).StatusCode);

        Assert.Empty(_stamps.Rows);
        await AssertWorksAsync(session, await TokenAsync(session));
    }

    [Fact]
    public async Task LogoutAll_UnusedMagicCode_IsCancelled_ButNotThoseOfOthers()
    {
        var session = await LoginAsync();
        var code = await MagicCodeAsync(await TokenAsync(session));
        var otherCode = await MagicCodeAsync(await TokenAsync(await LoginAsync("other")));

        await _session.RunLogoutAll(Request(session: session));

        Assert.IsType<UnauthorizedResult>(await _login.RunAuthenticate(Request($$"""{"code":"{{code}}"}""")));
        Assert.IsType<OkObjectResult>(await _login.RunAuthenticate(Request($$"""{"code":"{{otherCode}}"}""")));
    }

    [Fact]
    public async Task LogoutAll_WhileMagicCodeIsMade_GivesNoCode()
    {
        var session = await LoginAsync();
        var token = await TokenAsync(session);
        // Everything is ended after the token was checked, and right before the code is saved.
        _dataAccess.Setup(x => x.SaveMagicCode(220, It.IsAny<string>(), It.IsAny<TimeSpan>())).Returns(() => _session.RunLogoutAll(Request(session: session)));

        Assert.IsType<UnauthorizedResult>(await _magic.RunCreate(WithToken(token)));
    }

    [Fact]
    public async Task LogoutAll_StorageFails_DoesNotLookLikeItWorked()
    {
        var session = await LoginAsync();
        _stamps.OnSave = () => throw new InvalidOperationException();
        var request = Request(session: session);

        await Assert.ThrowsAsync<InvalidOperationException>(() => _session.RunLogoutAll(request));

        Assert.Equal(0, request.HttpContext.Response.Headers.SetCookie.Count);
    }

    [Fact]
    public async Task Logout_EndsOnlyThisBrowser()
    {
        var (laptop, phone) = (await LoginAsync(), await LoginAsync());
        _session.RunLogout(Request(session: laptop));
        await AssertWorksAsync(phone, await TokenAsync(phone));
    }

    [Fact]
    public async Task ChangePassword_EndsOtherLoginsButKeepsThisBrowser()
    {
        var (laptop, phone) = (await LoginAsync(), await LoginAsync());
        var phoneToken = await TokenAsync(phone);

        var newSession = await ChangePasswordAsync(laptop);

        await AssertEndedAsync(phone, phoneToken);
        await AssertWorksAsync(newSession, await TokenAsync(newSession));
    }

    [Fact]
    public async Task ChangePassword_LoginWithOldPasswordWhileSaving_IsEndedToo()
    {
        var laptop = await LoginAsync();
        string? intruder = null;
        _dataAccess.Setup(x => x.SavePassword(220, It.IsAny<string>(), It.IsAny<string>())).Returns(async (int id, string _, string hash) =>
        {
            intruder = await LoginAsync();
            return Save(id, hash);
        });

        var newSession = await ChangePasswordAsync(laptop);

        Assert.Null(await CodeAsync(intruder!));
        Assert.NotNull(await CodeAsync(newSession));
    }

    [Fact]
    public async Task Login_PasswordChangedWhileChecking_IsRefused()
    {
        // The old password was still right at the first look, but the new stamp is already there.
        var stale = _users[220];
        _dataAccess.Setup(x => x.GetUserByUsername("user")).ReturnsAsync(stale);
        Save(220, PasswordHasher.Hash("new password", "salt"));
        Assert.IsType<UnauthorizedResult>(await _login.RunLogin(LoginRequest("user", "old password")));
    }

    [Fact]
    public async Task ChangePassword_LoginsCannotBeEnded_KeepsOldPassword()
    {
        var session = await LoginAsync();
        _stamps.OnSave = () => throw new InvalidOperationException();
        await Assert.ThrowsAsync<InvalidOperationException>(() => ChangePasswordAsync(session));
        await LoginAsync();
    }

    [Fact]
    public async Task ChangePassword_EndingLoginsFailsOnlyAfterSaving_StillSucceeds()
    {
        var (laptop, phone) = (await LoginAsync(), await LoginAsync());
        var saves = 0;
        _stamps.OnSave = () => { if (++saves == 2) throw new InvalidOperationException(); };

        Assert.NotNull(await CodeAsync(await ChangePasswordAsync(laptop)));

        Assert.Equal(2, saves);
        Assert.Null(await CodeAsync(phone));
    }

    [Fact]
    public async Task ResetPassword_EndsAllLogins()
    {
        var session = await LoginAsync();
        var token = await TokenAsync(session);
        await RequestLinkAsync();

        await _reset.ResetAsync(_resetCode, "new password");

        await AssertEndedAsync(session, token);
        await LoginAsync(password: "new password");
    }

    [Fact]
    public async Task ResetPassword_WrongLink_EndsNothing()
    {
        var session = await LoginAsync();
        await RequestLinkAsync();
        await Assert.ThrowsAsync<InvalidResetCodeException>(() => _reset.ResetAsync("220.wrong", "new password"));
        Assert.NotNull(await CodeAsync(session));
    }

    [Fact]
    public async Task ResetPassword_LoginsCannotBeEnded_KeepsTheLink()
    {
        await RequestLinkAsync();
        _stamps.OnSave = () => throw new InvalidOperationException();
        await Assert.ThrowsAsync<InvalidOperationException>(() => _reset.ResetAsync(_resetCode, "new password"));

        _stamps.OnSave = null;
        await _reset.ResetAsync(_resetCode, "new password");
    }

    [Fact]
    public async Task UserLockedOrDeleted_LoginsStopWorking()
    {
        // The data access finds no such user.
        var session = await LoginAsync();
        var token = await TokenAsync(session);
        var code = await CodeAsync(session);
        var magicCode = await MagicCodeAsync(token);
        _users.Remove(220);

        await AssertEndedAsync(session, token);
        Assert.IsType<BadRequestObjectResult>(await RedeemAsync(code));
        Assert.IsType<UnauthorizedResult>(await _login.RunLogin(LoginRequest("user", "old password")));
        Assert.IsType<UnauthorizedResult>(await _login.RunAuthenticate(Request($$"""{"code":"{{magicCode}}"}""")));
    }

    [Fact]
    public async Task LoginsFromBeforeStamps_WorkUntilTheyAreEnded()
    {
        var session = await LoginAsync();
        Assert.DoesNotContain("stamp", Encoding.UTF8.GetString(System.Buffers.Text.Base64Url.DecodeFromChars(session.Split('.')[1])));
        await AssertWorksAsync(session, await TokenAsync(session));
    }

    [Theory]
    [InlineData("")]
    [InlineData("token=")]
    [InlineData("token=garbage")]
    [InlineData("other=1")]
    public async Task Introspect_NotAToken_IsNotActive(string form) => Assert.False(await IsActiveAsync(form));

    [Fact]
    public async Task Introspect_SessionOrRepeatedToken_IsNotActive()
    {
        var session = await LoginAsync();
        var token = await TokenAsync(session);
        Assert.False(await IsActiveAsync($"token={session}"));
        Assert.False(await IsActiveAsync($"token={token}&token={token}"));
    }

    [Fact]
    public async Task Introspect_NotAForm_Returns415()
    {
        Assert.Equal(415, Assert.IsType<StatusCodeResult>(await _introspect.RunIntrospect(Request("{}"))).StatusCode);
    }

    [Fact]
    public async Task Introspect_CannotCheck_Throws()
    {
        // The caller must not take this for a login that has been ended.
        var token = await TokenAsync(await LoginAsync());
        _dataAccess.Setup(x => x.GetUserByID(220)).ThrowsAsync(new InvalidOperationException());
        await Assert.ThrowsAsync<InvalidOperationException>(() => IsActiveAsync($"token={token}"));
    }

    private bool Save(int userID, string hash)
    {
        _users[userID] = _users[userID] with { PasswordHash = hash };
        return true;
    }

    private Task RequestLinkAsync() => _reset.RequestAsync("user", code => _resetCode = code);

    private async Task AssertWorksAsync(string session, string token)
    {
        Assert.IsType<NoContentResult>(await _session.RunCheck(Request(session: session)));
        Assert.True(await IsActiveAsync($"token={token}"));
        Assert.IsType<OkObjectResult>(await _magic.RunCreate(WithToken(token)));
    }

    private async Task AssertEndedAsync(string session, string token)
    {
        Assert.IsType<UnauthorizedResult>(await _session.RunCheck(Request(session: session)));
        Assert.Null(await CodeAsync(session));
        Assert.IsType<UnauthorizedResult>(await _password.RunChange(Request("""{"password":"old password","newPassword":"new password"}""", session)));
        Assert.False(await IsActiveAsync($"token={token}"));
        Assert.IsType<UnauthorizedResult>(await _magic.RunCreate(WithToken(token)));
    }

    private async Task<string> MagicCodeAsync(string token) => Assert.IsType<string>(Assert.IsType<OkObjectResult>(await _magic.RunCreate(WithToken(token))).Value);

    private static HttpRequest LoginRequest(string username, string password) => Request($$"""{"username":"{{username}}","password":"{{password}}"}""");

    private async Task<string> LoginAsync(string username = "user", string password = "old password")
    {
        var request = LoginRequest(username, password);
        Assert.IsType<NoContentResult>(await _login.RunLogin(request));
        return NewSession(request);
    }

    private async Task<string> ChangePasswordAsync(string session)
    {
        var request = Request("""{"password":"old password","newPassword":"new password"}""", session);
        Assert.IsType<AcceptedResult>(await _password.RunChange(request));
        return NewSession(request);
    }

    /// <summary>Null when the app is sent to the login page.</summary>
    private async Task<string?> CodeAsync(string session)
    {
        var request = Request(session: session);
        request.QueryString = new QueryString(AuthorizeQuery);
        var url = Assert.IsType<RedirectResult>(await _oauth.RunAuthorize(request)).Url;
        if (url.StartsWith("/login"))
            return null;
        return url.Split("code=")[1].Split('&')[0];
    }

    private Task<IActionResult> RedeemAsync(string? code) =>
        _oauth.RunToken(Form($"grant_type=authorization_code&code={code}&client_id=app&redirect_uri=https%3A%2F%2Fa.example%2Fcb&code_verifier={Verifier}"));

    private async Task<string> TokenAsync(string session) =>
        Assert.IsType<TokenResponse>(Assert.IsType<OkObjectResult>(await RedeemAsync(await CodeAsync(session))).Value).AccessToken;

    private async Task<bool> IsActiveAsync(string form) =>
        Assert.IsType<IntrospectResponse>(Assert.IsType<OkObjectResult>(await _introspect.RunIntrospect(Form(form))).Value).Active;

    private static string NewSession(HttpRequest request) =>
        Assert.Single(request.HttpContext.Response.Headers.SetCookie)!.Split("; ")[0].Split('=', 2)[1];

    private static HttpRequest WithToken(string token)
    {
        var request = Request();
        request.Headers["X-Custom-Authorization"] = "token " + token;
        return request;
    }

    private static HttpRequest Form(string form) => Request(form, contentType: "application/x-www-form-urlencoded");

    private static HttpRequest Request(string body = "", string? session = null, string contentType = "application/json")
    {
        var request = new DefaultHttpContext().Request;
        request.Method = "POST";
        request.ContentType = contentType;
        request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
        if (session != null)
            request.Headers.Cookie = $"__Host-hress-session={session}";
        return request;
    }
}
