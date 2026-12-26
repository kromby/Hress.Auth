using Azure;
using Azure.Communication.Email;
using Ez.Hress.Auth.Entities;
using Ez.Hress.Auth.UseCases;

namespace Ez.Hress.Auth.Services;

/// <summary>Sends through Azure Communication Services.</summary>
public class AcsEmailSender : IEmailSender
{
    private readonly EmailClient _client;
    private readonly string _fromAddress;

    public AcsEmailSender(EmailClient client, string fromAddress)
    {
        _client = client;
        _fromAddress = fromAddress;
    }

    public bool IsSetUp => true;

    public Task SendPasswordResetAsync(PasswordResetRecipient recipient, string link) =>
        SendAsync(recipient.Email, EmailTemplates.PasswordReset(recipient.Username, link));

    public Task SendPasswordChangedAsync(PasswordResetRecipient recipient) =>
        SendAsync(recipient.Email, EmailTemplates.PasswordChanged(recipient.Username));

    /// <summary>Hands the email over without waiting for it to be delivered.</summary>
    private Task SendAsync(string to, (string Subject, string Html, string Text) email) =>
        _client.SendAsync(WaitUntil.Started, new EmailMessage(_fromAddress, to, new EmailContent(email.Subject) { Html = email.Html, PlainText = email.Text }));
}
