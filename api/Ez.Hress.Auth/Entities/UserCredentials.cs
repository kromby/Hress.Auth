namespace Ez.Hress.Auth.Entities;

/// <summary>A user's id and stored password hash. <see cref="PasswordHash"/> is null when the user has no password set.</summary>
public record UserCredentials(int UserID, string? PasswordHash)
{
    /// <summary>Keeps the hash out of logs and error messages.</summary>
    public override string ToString() => $"{nameof(UserCredentials)} {{ UserID = {UserID} }}";
}
