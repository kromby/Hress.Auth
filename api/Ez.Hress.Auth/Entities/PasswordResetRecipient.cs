using System.Net.Mail;

namespace Ez.Hress.Auth.Entities;

/// <summary>An active user and the email address a password link may be sent to.</summary>
public record PasswordResetRecipient(int UserID, string Username, string Email)
{
    /// <summary>The old site doesn't check the addresses people type in, so some can't be sent to.</summary>
    public static bool IsEmailAddress(string value) =>
        !value.Any(char.IsWhiteSpace) && MailAddress.TryCreate(value, out var address) && address.Address == value && address.Host.Contains('.') && !address.Host.EndsWith('.');

    /// <summary>Keeps the email address out of logs and error messages.</summary>
    public override string ToString() => $"{nameof(PasswordResetRecipient)} {{ UserID = {UserID} }}";
}
