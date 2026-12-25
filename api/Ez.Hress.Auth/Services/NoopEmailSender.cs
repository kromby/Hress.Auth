using Ez.Hress.Auth.Entities;
using Ez.Hress.Auth.UseCases;
using Microsoft.Extensions.Logging;

namespace Ez.Hress.Auth.Services;

/// <summary>Used when email isn't set up. Never logs the link: whoever reads it can set the user's password.</summary>
public class NoopEmailSender : IEmailSender
{
    private readonly ILogger<NoopEmailSender> _log;

    public NoopEmailSender(ILogger<NoopEmailSender> log) => _log = log;

    public bool IsSetUp => false;

    public Task SendPasswordResetAsync(PasswordResetRecipient recipient, string link) => Warn(recipient);

    public Task SendPasswordChangedAsync(PasswordResetRecipient recipient) => Warn(recipient);

    private Task Warn(PasswordResetRecipient recipient)
    {
        _log.LogError("[{Class}] Email is not set up. Nothing was sent to user {UserID}.", nameof(NoopEmailSender), recipient.UserID);
        return Task.CompletedTask;
    }
}
