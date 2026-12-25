namespace Ez.Hress.Auth.Entities;

/// <summary>An active user and the email address a password link may be sent to.</summary>
public record PasswordResetRecipient(int UserID, string Username, string Email)
{
    /// <summary>Keeps the email address out of logs and error messages.</summary>
    public override string ToString() => $"{nameof(PasswordResetRecipient)} {{ UserID = {UserID} }}";
}
