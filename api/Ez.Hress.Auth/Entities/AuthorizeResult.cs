namespace Ez.Hress.Auth.Entities;

public enum AuthorizeOutcome
{
    /// <summary>Unknown client or redirect URI. Show an error and never redirect.</summary>
    Refused,

    /// <summary>The request is valid, but the user has to log in first.</summary>
    LoginRequired,

    /// <summary>Send the browser to <see cref="AuthorizeResult.Location"/>, which has a code or an error.</summary>
    Redirect,
}

public record AuthorizeResult(AuthorizeOutcome Outcome, string? Location = null);
