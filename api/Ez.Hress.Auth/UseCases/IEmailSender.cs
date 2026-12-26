using Ez.Hress.Auth.Entities;

namespace Ez.Hress.Auth.UseCases;

public interface IEmailSender
{
    /// <summary>False when the email settings are missing, so nothing can be sent.</summary>
    bool IsSetUp { get; }

    Task SendPasswordResetAsync(PasswordResetRecipient recipient, string link);

    Task SendPasswordChangedAsync(PasswordResetRecipient recipient);
}
