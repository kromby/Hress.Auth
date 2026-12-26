using Ez.Hress.Auth.Entities;
using Ez.Hress.Auth.UseCases;
using Microsoft.Extensions.Logging;
using Moq;

namespace Ez.Hress.Auth.UnitTest.UseCases;

public class PasswordResetInteractorTests
{
    private static readonly PasswordResetRecipient User = new(220, "user", "user@example.com");

    private readonly Mock<IAuthenticationDataAccess> _dataAccess = new();
    private readonly InMemoryPasswordResets _codes = new();
    private readonly InMemoryLoginStamps _stamps = new();
    private readonly PasswordAttemptsInteractor _attempts;
    private readonly Mock<IEmailSender> _email = new();
    private readonly Mock<ILogger<PasswordResetInteractor>> _log = new();
    private readonly Clock _clock = new();
    private readonly List<string> _links = [];
    private readonly PasswordResetInteractor _interactor;

    public PasswordResetInteractorTests()
    {
        _attempts = InMemoryPasswordAttempts.Interactor(time: _clock);
        SetupFound(User);
        _dataAccess.Setup(x => x.GetPasswordResetRecipient(220)).ReturnsAsync(User);
        _dataAccess.Setup(x => x.ResetPassword(220, It.IsAny<string>())).ReturnsAsync(true);
        _email.SetupGet(x => x.IsSetUp).Returns(true);
        _email.Setup(x => x.SendPasswordResetAsync(It.IsAny<PasswordResetRecipient>(), It.IsAny<string>()))
            .Callback((PasswordResetRecipient _, string link) => _links.Add(link)).Returns(Task.CompletedTask);
        _interactor = new PasswordResetInteractor(new AuthenticationInfo("token-key-token-key-token-key-0123456789", "issuer", "audience", "salt"),
            _dataAccess.Object, _codes, _attempts, TestLogins.Interactor(_stamps), _email.Object, _clock, _log.Object);
    }

    [Theory]
    [InlineData("user")]
    [InlineData(" USER ")]
    [InlineData("User@Example.com")]
    public async Task Link_SetsNewPassword_Once(string typed)
    {
        await RequestAsync(typed);
        var code = Assert.Single(_links);
        Assert.DoesNotContain(code, _codes.Rows[220].CodeHash);

        await _interactor.ResetAsync(code, "new password");

        _dataAccess.Verify(x => x.ResetPassword(220, PasswordHasher.Hash("new password", "salt")), Times.Once);
        _email.Verify(x => x.SendPasswordChangedAsync(User), Times.Once);
        await AssertRefusedAsync(code);
    }

    [Fact]
    public async Task Request_NobodyFound_SendsNothing()
    {
        SetupFound();
        await RequestAsync("nobody");
        Assert.Empty(_links);
        Assert.Empty(_codes.Rows);
    }

    [Fact]
    public async Task Request_OtherSpellingThanStored_SendsNothing()
    {
        // SQL Server can treat these as the same.
        await RequestAsync("üser");
        Assert.Empty(_links);
    }

    [Fact]
    public async Task Request_SeveralUsersAndAddresses_SendsOnePerUser()
    {
        var newest = User with { Email = "new@example.com" };
        var other = new PasswordResetRecipient(221, "other", "user@example.com");
        SetupFound(newest, User, other);

        await RequestAsync("user@example.com");
        await RequestAsync("user");

        _email.Verify(x => x.SendPasswordResetAsync(User, It.IsAny<string>()), Times.Once);
        _email.Verify(x => x.SendPasswordResetAsync(other, It.IsAny<string>()), Times.Once);
        _email.Verify(x => x.SendPasswordResetAsync(newest, It.IsAny<string>()), Times.Once);
    }

    [Theory]
    [InlineData("user")]
    [InlineData("nobody")]
    public async Task Request_TooMany_RefusedWhetherOrNotTheUserExists(string typed)
    {
        for (var i = 0; i < PasswordAttemptsInteractor.FreeAttempts; i++)
            await RequestAsync(typed);
        await Assert.ThrowsAsync<TooManyAttemptsException>(() => RequestAsync(typed));
    }

    [Fact]
    public async Task Request_TooManyForOneUserInDifferentWays_StopsSendingWithoutShowingIt()
    {
        for (var i = 0; i < PasswordAttemptsInteractor.FreeAttempts; i++)
        {
            await RequestAsync("user");
            if (i < PasswordAttemptsInteractor.FreeAttempts - 1)
                await RequestAsync("user@example.com");
        }
        Assert.Equal(PasswordAttemptsInteractor.FreeAttempts, _links.Count);
    }

    [Fact]
    public async Task Request_SendingFails_IsNotShown_AndOthersStillGetTheirs()
    {
        var other = new PasswordResetRecipient(221, "other", User.Email);
        SetupFound(User, other);
        _email.Setup(x => x.SendPasswordResetAsync(User, It.IsAny<string>())).ThrowsAsync(new InvalidOperationException($"{User.Email} refused"));

        await RequestAsync(User.Email);

        _email.Verify(x => x.SendPasswordResetAsync(other, It.IsAny<string>()), Times.Once);
        AssertNotLogged(User.Email);
    }

    [Fact]
    public async Task Request_CountPerUserFails_IsNotShown()
    {
        // Only existing users have this count, so an error would show that the user exists.
        var attempts = new Mock<IPasswordAttemptsDataAccess>();
        attempts.SetupSequence(x => x.GetPasswordAttempts(It.IsAny<string>())).ReturnsAsync((PasswordAttempts?)null).ThrowsAsync(new InvalidOperationException());
        attempts.Setup(x => x.SavePasswordAttempts(It.IsAny<string>(), It.IsAny<PasswordAttempts>())).ReturnsAsync(true);
        var interactor = new PasswordResetInteractor(new AuthenticationInfo("token-key-token-key-token-key-0123456789", "issuer", "audience", "salt"),
            _dataAccess.Object, _codes, InMemoryPasswordAttempts.Interactor(attempts.Object, _clock), TestLogins.Interactor(), _email.Object, _clock, _log.Object);

        await interactor.RequestAsync("user", code => code);

        Assert.Empty(_links);
    }

    [Fact]
    public async Task Log_HoldsNoSecrets()
    {
        await RequestAsync("user@example.com");
        await _interactor.ResetAsync(_links[0], "new password");
        await AssertRefusedAsync(_links[0]);
        AssertNotLogged("user@example.com", _links[0].Split('.')[1], "new password");
    }

    [Theory]
    [InlineData("user@example.com", true)]
    [InlineData("@", false)]
    [InlineData("a@", false)]
    [InlineData("@b.is", false)]
    [InlineData("foo @ bar.is", false)]
    [InlineData("a@b.is, c@d.is", false)]
    [InlineData("Name <a@b.is>", false)]
    [InlineData("a@localhost", false)]
    [InlineData("a@gmail.", false)]
    [InlineData("", false)]
    public void Recipient_IsEmailAddress(string value, bool expected) => Assert.Equal(expected, PasswordResetRecipient.IsEmailAddress(value));

    [Theory]
    [InlineData("user")]
    [InlineData("nobody")]
    public async Task Request_EmailNotSetUp_FailsForEveryoneAndKeepsEarlierLink(string typed)
    {
        await RequestAsync("user");
        _email.SetupGet(x => x.IsSetUp).Returns(false);
        await Assert.ThrowsAsync<InvalidOperationException>(() => RequestAsync(typed));
        await _interactor.ResetAsync(_links[0], "new password");
    }

    [Fact]
    public async Task Request_NoOrTooLongInput_Throws()
    {
        foreach (var typed in new[] { "", " ", new string('a', PasswordResetInteractor.MaximumInputLength + 1) })
            await Assert.ThrowsAsync<ArgumentException>(() => RequestAsync(typed));
        _dataAccess.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task Reset_AfterNewerLink_OldOneIsRefused()
    {
        await RequestAsync("user");
        await RequestAsync("user");
        await AssertRefusedAsync(_links[0]);
        await _interactor.ResetAsync(_links[1], "new password");
    }

    [Fact]
    public async Task Reset_AfterExpiry_IsRefused()
    {
        await RequestAsync("user");
        _clock.Now += PasswordResetInteractor.CodeLifetime;
        await AssertRefusedAsync(_links[0]);
    }

    [Fact]
    public async Task Reset_WrongCode_IsRefusedAndKeepsTheRealOne()
    {
        await RequestAsync("user");
        foreach (var code in new[] { "", ".", "220", "220.", "220.wrong", "-220.x", "0.x", "999." + _links[0].Split('.')[1], _links[0] + ".x", _links[0].ToUpperInvariant() })
            await AssertRefusedAsync(code);
        await _interactor.ResetAsync(_links[0], "new password");
    }

    [Fact]
    public async Task Reset_ShortPassword_KeepsTheLink()
    {
        await RequestAsync("user");
        await Assert.ThrowsAsync<ArgumentException>(() => _interactor.ResetAsync(_links[0], "short"));
        await _interactor.ResetAsync(_links[0], "new password");
    }

    [Fact]
    public async Task Reset_UserLockedAfterLinkWasSent_IsRefused()
    {
        await RequestAsync("user");
        _dataAccess.Setup(x => x.GetPasswordResetRecipient(220)).ReturnsAsync((PasswordResetRecipient?)null);
        await AssertRefusedAsync(_links[0]);
        _dataAccess.Verify(x => x.ResetPassword(It.IsAny<int>(), It.IsAny<string>()), Times.Never);
    }

    [Fact]
    public async Task Reset_UserLockedWhileSaving_IsRefused()
    {
        await RequestAsync("user");
        _dataAccess.Setup(x => x.ResetPassword(220, It.IsAny<string>())).ReturnsAsync(false);
        await AssertRefusedAsync(_links[0]);
        _email.Verify(x => x.SendPasswordChangedAsync(It.IsAny<PasswordResetRecipient>()), Times.Never);
    }

    [Fact]
    public async Task Reset_InParallel_WorksOnce()
    {
        await RequestAsync("user");
        var results = await Task.WhenAll(Enumerable.Range(0, 5).Select(async _ =>
        {
            try { await _interactor.ResetAsync(_links[0], "new password"); return true; }
            catch (InvalidResetCodeException) { return false; }
        }));
        Assert.Single(results, ok => ok);
    }

    [Fact]
    public async Task Reset_StartsLoginCountOver()
    {
        for (var i = 0; i < PasswordAttemptsInteractor.FreeAttempts; i++)
            await _attempts.CountLoginAsync("user");
        await Assert.ThrowsAsync<TooManyAttemptsException>(() => _attempts.CountLoginAsync("user"));

        await RequestAsync("user");
        await _interactor.ResetAsync(_links[0], "new password");

        await _attempts.CountLoginAsync("user");
        // But asking for links is still limited, or the inbox could be flooded.
        for (var i = 1; i < PasswordAttemptsInteractor.FreeAttempts; i++)
            await RequestAsync("user");
        await Assert.ThrowsAsync<TooManyAttemptsException>(() => RequestAsync("user"));
    }

    [Fact]
    public async Task Reset_NoticeFails_StillSucceeds()
    {
        _email.Setup(x => x.SendPasswordChangedAsync(User)).ThrowsAsync(new InvalidOperationException());
        await RequestAsync("user");
        await _interactor.ResetAsync(_links[0], "new password");
    }

    private void SetupFound(params PasswordResetRecipient[] recipients) =>
        _dataAccess.Setup(x => x.GetPasswordResetRecipients(It.IsAny<string>())).ReturnsAsync(recipients);

    private void AssertNotLogged(params string[] secrets)
    {
        var text = string.Join('\n', _log.Invocations.Where(i => i.Method.Name == "Log").Select(i => $"{i.Arguments[2]} {i.Arguments[3]}"));
        Assert.NotEmpty(text);
        Assert.All(secrets, secret => Assert.DoesNotContain(secret, text));
    }

    private Task RequestAsync(string typed) => _interactor.RequestAsync(typed, code => code);

    private Task AssertRefusedAsync(string code) => Assert.ThrowsAsync<InvalidResetCodeException>(() => _interactor.ResetAsync(code, "new password"));

    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = DateTimeOffset.UnixEpoch;
        public override DateTimeOffset GetUtcNow() => Now;
    }
}
