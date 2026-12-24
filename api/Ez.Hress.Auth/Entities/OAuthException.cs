namespace Ez.Hress.Auth.Entities;

/// <summary>A token request was refused. <see cref="Error"/> is the OAuth error code the client gets.</summary>
public class OAuthException : Exception
{
    public const string InvalidRequest = "invalid_request";
    public const string InvalidClient = "invalid_client";
    public const string InvalidGrant = "invalid_grant";
    public const string UnsupportedGrantType = "unsupported_grant_type";
    public const string UnsupportedResponseType = "unsupported_response_type";

    /// <param name="error">OAuth error code, sent to the client.</param>
    /// <param name="reason">Why, for our own log only.</param>
    public OAuthException(string error, string reason) : base(reason)
    {
        Error = error;
    }

    public string Error { get; }
}
