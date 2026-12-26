using Ez.Hress.Auth.Entities;
using Ez.Hress.Auth.UseCases;
using Microsoft.Extensions.Logging;
using Moq;

namespace Ez.Hress.Auth.UnitTest.UseCases;

public class OAuthInteractorTests
{
    // The example pair from RFC 7636, appendix B.
    private const string Verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private const string Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    private const string Callback = "https://www.hress.org/login/callback";

    private readonly FakeCodes _codes = new();
    private readonly InMemoryLoginStamps _stamps = new();
    private readonly FakeTime _time = new();
    private readonly OAuthInteractor _interactor;

    public OAuthInteractorTests()
    {
        var registry = new OAuthClientRegistry([
            new OAuthClient("hress-org", "Hress.org", [Callback, "https://www.hress.org/cb?x=1"], ["https://www.hress.org/"], ["https://www.hress.org/profile"]),
            new OAuthClient("other", "Other", ["https://other.example/cb", Callback], []),
        ]);
        var issuer = new Mock<ITokenIssuer>();
        issuer.Setup(x => x.CreateAccessToken(new UserLogin(220))).Returns(new AccessToken("token-for-220", TimeSpan.FromDays(7)));
        _interactor = new OAuthInteractor(registry, _codes, issuer.Object, TestLogins.Interactor(_stamps), _time, Mock.Of<ILogger<OAuthInteractor>>());
    }

    private static AuthorizeRequest Valid => new("code", "hress-org", Callback, "st&te=1", Challenge, "S256");
    private static TokenRequest Redeem(string code) => new("authorization_code", code, Callback, "hress-org", Verifier);

    [Fact]
    public async Task FullFlow_ReturnsTokenForUser()
    {
        var token = await _interactor.RedeemCodeAsync(Redeem(await GetCode()));
        Assert.Equal("token-for-220", token.Value);
    }

    [Fact]
    public async Task Authorize_LoggedIn_RedirectsWithCodeAndUnchangedState()
    {
        var result = await _interactor.AuthorizeAsync(Valid, new UserLogin(220));

        Assert.Equal(AuthorizeOutcome.Redirect, result.Outcome);
        Assert.StartsWith(Callback + "?code=", result.Location);
        Assert.EndsWith("&state=st%26te%3D1", result.Location);
    }

    [Fact]
    public async Task Authorize_StoresOnlyTheHashOfTheCode()
    {
        var code = await GetCode();
        Assert.True(code.Length >= 43);
        Assert.DoesNotContain(code, Assert.Single(_codes.Stored).Key);
    }

    [Fact]
    public async Task Authorize_RedirectUriWithQuery_KeepsIt()
    {
        var result = await _interactor.AuthorizeAsync(Valid with { RedirectUri = "https://www.hress.org/cb?x=1" }, new UserLogin(220));
        Assert.StartsWith("https://www.hress.org/cb?x=1&code=", result.Location);
    }

    [Fact]
    public async Task Authorize_NotLoggedIn_RequiresLoginAndIssuesNoCode()
    {
        var result = await _interactor.AuthorizeAsync(Valid, null);
        Assert.Equal(new AuthorizeResult(AuthorizeOutcome.LoginRequired), result);
        Assert.Empty(_codes.Stored);
    }

    [Theory]
    [InlineData(null, Callback)]
    [InlineData("unknown", Callback)]
    [InlineData("HRESS-ORG", Callback)]
    [InlineData("hress-org", null)]
    [InlineData("hress-org", "https://www.hress.org/login/callback/")]
    [InlineData("hress-org", "https://www.hress.org/login/callback?next=https://evil.example")]
    [InlineData("hress-org", "https://www.hress.org.evil.example/login/callback")]
    [InlineData("hress-org", "http://www.hress.org/login/callback")]
    [InlineData("hress-org", "https://other.example/cb")]
    public async Task Authorize_UnknownClientOrRedirectUri_NeverRedirects(string? clientID, string? redirectUri)
    {
        // Also when the rest of the request is wrong: the error must not be sent anywhere.
        foreach (var request in new[] { Valid, Valid with { ResponseType = "token", State = null } })
        {
            var result = await _interactor.AuthorizeAsync(request with { ClientID = clientID, RedirectUri = redirectUri }, new UserLogin(220));
            Assert.Equal(new AuthorizeResult(AuthorizeOutcome.Refused), result);
        }
        Assert.Empty(_codes.Stored);
    }

    [Theory]
    [InlineData(null, "s", Challenge, "S256", "invalid_request&state=s")]
    [InlineData("token", "s", Challenge, "S256", "unsupported_response_type&state=s")]
    [InlineData("code", null, Challenge, "S256", "invalid_request")]
    [InlineData("code", "s", null, "S256", "invalid_request&state=s")]
    [InlineData("code", "s", "too-short", "S256", "invalid_request&state=s")]
    [InlineData("code", "s", Challenge, "plain", "invalid_request&state=s")]
    [InlineData("code", "s", Challenge, null, "invalid_request&state=s")]
    public async Task Authorize_OtherMistake_RedirectsWithError(string? responseType, string? state, string? challenge, string? method, string expected)
    {
        var result = await _interactor.AuthorizeAsync(new AuthorizeRequest(responseType, "hress-org", Callback, state, challenge, method), new UserLogin(220));
        Assert.Equal(new AuthorizeResult(AuthorizeOutcome.Redirect, $"{Callback}?error={expected}"), result);
        Assert.Empty(_codes.Stored);
    }

    [Theory]
    [InlineData("hress-org", "https://www.hress.org/", true)]
    [InlineData("hress-org", "https://www.hress.org/profile", true)]
    [InlineData("hress-org", "https://www.hress.org/profile/", false)]
    [InlineData("hress-org", "https://www.hress.org.evil.example/", false)]
    [InlineData("hress-org", Callback, false)]
    [InlineData("hress-org", null, false)]
    [InlineData("other", "https://www.hress.org/", false)]
    [InlineData("unknown", "https://www.hress.org/", false)]
    [InlineData(null, "https://www.hress.org/", false)]
    public void CanReturnTo_OnlyRegisteredAddresses(string? clientID, string? uri, bool expected)
    {
        Assert.Equal(expected, _interactor.CanReturnTo(clientID, uri));
    }

    [Fact]
    public async Task Redeem_Twice_FailsTheSecondTime()
    {
        var code = await GetCode();
        await _interactor.RedeemCodeAsync(Redeem(code));
        await AssertRefused("invalid_grant", Redeem(code));
    }

    [Theory]
    [InlineData(59, null)]
    [InlineData(60, "invalid_grant")]
    public async Task Redeem_ChecksExpiry(int secondsLater, string? expectedError)
    {
        var code = await GetCode();
        _time.Now += TimeSpan.FromSeconds(secondsLater);

        if (expectedError == null)
            Assert.Equal("token-for-220", (await _interactor.RedeemCodeAsync(Redeem(code))).Value);
        else
            await AssertRefused(expectedError, Redeem(code));
    }

    [Fact]
    public async Task Redeem_WrongVerifier_FailsAndUsesUpTheCode()
    {
        var code = await GetCode();
        await AssertRefused("invalid_grant", Redeem(code) with { CodeVerifier = new string('a', 43) });
        await AssertRefused("invalid_grant", Redeem(code));
    }

    [Fact]
    public async Task Redeem_ChallengeAsVerifier_Fails()
    {
        await AssertRefused("invalid_grant", Redeem(await GetCode()) with { CodeVerifier = Challenge });
    }

    [Fact]
    public async Task Redeem_ByOtherClientWithSameRedirectUri_FailsAndUsesUpTheCode()
    {
        var code = await GetCode();
        await AssertRefused("invalid_grant", Redeem(code) with { ClientID = "other" });
        await AssertRefused("invalid_grant", Redeem(code));
    }

    [Fact]
    public async Task Redeem_OtherRedirectUri_FailsAndUsesUpTheCode()
    {
        var code = await GetCode();
        await AssertRefused("invalid_grant", Redeem(code) with { RedirectUri = "https://www.hress.org/cb?x=1" });
        await AssertRefused("invalid_grant", Redeem(code));
    }

    [Fact]
    public async Task Redeem_BadRequest_ReturnsErrorAndKeepsTheCode()
    {
        var valid = Redeem(await GetCode());

        await AssertRefused("invalid_request", valid with { GrantType = null });
        await AssertRefused("unsupported_grant_type", valid with { GrantType = "password" });
        await AssertRefused("invalid_request", valid with { Code = null });
        await AssertRefused("invalid_request", valid with { RedirectUri = null });
        await AssertRefused("invalid_request", valid with { ClientID = null });
        await AssertRefused("invalid_request", valid with { CodeVerifier = null });
        await AssertRefused("invalid_request", valid with { CodeVerifier = "short" });
        await AssertRefused("invalid_request", valid with { CodeVerifier = new string('a', 129) });
        await AssertRefused("invalid_request", valid with { CodeVerifier = Verifier + "+" });
        await AssertRefused("invalid_client", valid with { ClientID = "unknown" });
        await AssertRefused("invalid_grant", valid with { Code = "unknown" });

        Assert.Equal("token-for-220", (await _interactor.RedeemCodeAsync(valid)).Value);
    }

    private async Task<string> GetCode()
    {
        var result = await _interactor.AuthorizeAsync(Valid, new UserLogin(220));
        return result.Location!.Split("code=")[1].Split('&')[0];
    }

    private async Task AssertRefused(string expected, TokenRequest request)
    {
        var ex = await Assert.ThrowsAsync<OAuthException>(() => _interactor.RedeemCodeAsync(request));
        Assert.Equal(expected, ex.Error);
    }

    private sealed class FakeCodes : IAuthorizationCodeDataAccess
    {
        public Dictionary<string, AuthorizationCode> Stored { get; } = [];

        public Task SaveAuthorizationCode(string codeHash, AuthorizationCode authorizationCode)
        {
            Stored.Add(codeHash, authorizationCode);
            return Task.CompletedTask;
        }

        public Task<AuthorizationCode?> TakeAuthorizationCode(string codeHash)
        {
            Stored.Remove(codeHash, out var code);
            return Task.FromResult(code);
        }
    }

    private sealed class FakeTime : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = DateTimeOffset.UnixEpoch.AddYears(56);
        public override DateTimeOffset GetUtcNow() => Now;
    }
}
