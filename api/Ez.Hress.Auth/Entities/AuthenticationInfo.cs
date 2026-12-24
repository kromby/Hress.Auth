using System.Text;

namespace Ez.Hress.Auth.Entities;

/// <summary>
/// Token signing and password hashing settings.
/// <see cref="Salt"/> must equal Hress.Org's current salt, or existing passwords stop matching.
/// </summary>
public class AuthenticationInfo
{
    public AuthenticationInfo(string key, string issuer, string audience, string salt)
    {
        Key = key;
        Issuer = issuer;
        Audience = audience;
        Salt = salt;
    }

    public string Key { get; set; }
    public string Issuer { get; set; }
    public string Audience { get; set; }
    public string Salt { get; set; }

    public void Validate()
    {
        if (string.IsNullOrWhiteSpace(Key))
            throw new ArgumentNullException(nameof(Key));

        // HS256 needs 256 bits. Checked here so a bad key fails before a one-use code is redeemed.
        if (Encoding.UTF8.GetByteCount(Key) < 32)
            throw new ArgumentException("Token key must be at least 32 bytes.", nameof(Key));

        if (string.IsNullOrWhiteSpace(Issuer))
            throw new ArgumentNullException(nameof(Issuer));

        if (string.IsNullOrWhiteSpace(Audience))
            throw new ArgumentNullException(nameof(Audience));

        if (string.IsNullOrEmpty(Salt))
            throw new ArgumentNullException(nameof(Salt));
    }
}
