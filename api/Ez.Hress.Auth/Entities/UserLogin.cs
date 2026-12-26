namespace Ez.Hress.Auth.Entities;

/// <summary>
/// A user who has logged in, and the user's login stamp at that time. Sessions, authorization codes and access tokens carry it.
/// They work only while it is still the user's stamp, so a new stamp ends all of them.
/// </summary>
/// <param name="Stamp">Random, not a secret. Null until the user's logins are ended for the first time, and in tokens from before #824.</param>
public record UserLogin(int UserID, string? Stamp = null)
{
    /// <summary>Claim for the stamp, in sessions and access tokens.</summary>
    public const string StampClaim = "stamp";
}
