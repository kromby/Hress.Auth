using Ez.Hress.Auth.Entities;
using Ez.Hress.Auth.UseCases;
using Microsoft.Extensions.Logging;

namespace Ez.Hress.Auth.Services;

/// <summary>For local development only: writes the email, with its link, to the log instead of sending it.</summary>
public class ConsoleEmailSender : IEmailSender
{
    private readonly ILogger<ConsoleEmailSender> _log;

    public ConsoleEmailSender(ILogger<ConsoleEmailSender> log) => _log = log;

    public bool IsSetUp => true;

    public Task SendPasswordResetAsync(PasswordResetRecipient recipient, string link) => Write(recipient, EmailTemplates.PasswordReset(recipient.Username, link));

    public Task SendPasswordChangedAsync(PasswordResetRecipient recipient) => Write(recipient, EmailTemplates.PasswordChanged(recipient.Username));

    private Task Write(PasswordResetRecipient recipient, (string Subject, string Html, string Text) email)
    {
        _log.LogInformation("[DEV EMAIL] To user {UserID}. {Subject}\n{Body}", recipient.UserID, email.Subject, email.Text);
        return Task.CompletedTask;
    }
}
