namespace Ez.Hress.Auth.FunctionsApi;

/// <summary>
/// The auth app's own public address (scheme + host + port), from configuration.
/// The host headers the Static Web Apps managed API receives are not documented, so they are not relied on.
/// </summary>
public class PublicSite
{
    public PublicSite(string? origin)
    {
        Origin = (origin ?? string.Empty).Trim().TrimEnd('/');
    }

    public string Origin { get; }

    public bool IsOwnOrigin(string origin) =>
        Origin.Length > 0 && string.Equals(origin, Origin, StringComparison.OrdinalIgnoreCase);
}
