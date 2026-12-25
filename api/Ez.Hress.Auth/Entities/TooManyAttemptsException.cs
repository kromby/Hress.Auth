namespace Ez.Hress.Auth.Entities;

/// <summary>Too many wrong passwords. No password is checked until <see cref="RetryAfter"/> has passed.</summary>
public class TooManyAttemptsException : Exception
{
    public TooManyAttemptsException(TimeSpan retryAfter)
        : base("Too many password attempts.")
    {
        RetryAfter = retryAfter;
    }

    public TimeSpan RetryAfter { get; }
}
