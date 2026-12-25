namespace Ez.Hress.Auth.Entities;

/// <summary>The code from a password link is unknown, expired, already used or replaced by a newer one.</summary>
public class InvalidResetCodeException : Exception
{
    public InvalidResetCodeException() : base("The password reset code is not valid.")
    {
    }
}
