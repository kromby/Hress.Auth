using Ez.Hress.Auth.Entities;

namespace Ez.Hress.Auth.UseCases;

public interface IEmailSender
{
    Task SendPasswordResetAsync(PasswordResetRecipient recipient, string link);

    Task SendPasswordChangedAsync(PasswordResetRecipient recipient);
}
