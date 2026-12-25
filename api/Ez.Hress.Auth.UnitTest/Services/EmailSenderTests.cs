using Azure;
using Azure.Communication.Email;
using Ez.Hress.Auth.Entities;
using Ez.Hress.Auth.Services;
using Microsoft.Extensions.Logging;
using Moq;

namespace Ez.Hress.Auth.UnitTest.Services;

public class EmailSenderTests
{
    private const string Link = "https://auth.example/reset?client_id=app&return_uri=x#220.abc";
    private static readonly PasswordResetRecipient User = new(220, "<b>user</b>", "user@example.com");

    [Fact]
    public async Task Acs_SendsLinkToTheUser_WithoutWaitingForDelivery()
    {
        var client = new Mock<EmailClient>();
        EmailMessage? sent = null;
        client.Setup(x => x.SendAsync(WaitUntil.Started, It.IsAny<EmailMessage>(), It.IsAny<CancellationToken>()))
            .Callback((WaitUntil _, EmailMessage message, CancellationToken _) => sent = message);

        await new AcsEmailSender(client.Object, "from@example.com").SendPasswordResetAsync(User, Link);

        Assert.Equal("from@example.com", sent!.SenderAddress);
        Assert.Equal("user@example.com", Assert.Single(sent.Recipients.To).Address);
        Assert.Contains(Link, sent.Content.PlainText);
        Assert.Contains($"href=\"{Link.Replace("&", "&amp;")}\"", sent.Content.Html);
        Assert.DoesNotContain("<b>", sent.Content.Html);
    }

    [Fact]
    public async Task Noop_NeverLogsLinkOrAddress()
    {
        var log = new Mock<ILogger<NoopEmailSender>>();
        await new NoopEmailSender(log.Object).SendPasswordResetAsync(User, Link);

        var text = Assert.Single(log.Invocations, i => i.Method.Name == "Log").Arguments[2].ToString();
        Assert.DoesNotContain("220.abc", text);
        Assert.DoesNotContain("@", text);
    }
}
