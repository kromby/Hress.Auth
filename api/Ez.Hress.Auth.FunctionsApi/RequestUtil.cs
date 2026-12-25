using Ez.Hress.Auth.Entities;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using System.Globalization;
using System.Net;

namespace Ez.Hress.Auth.FunctionsApi;

internal static class RequestUtil
{
    private const string UnknownIp = "0.0.0.0";

    /// <summary>
    /// Client IP as an IPv4 string, for the "last logged in from" field only. Behind Static Web Apps the
    /// connection IP is the front end, so the first X-Forwarded-For entry is used when present.
    /// That entry may be set by the caller: never use this value for access decisions or rate limiting.
    /// </summary>
    public static string GetClientIp(HttpRequest req)
    {
        var forwarded = req.Headers["X-Forwarded-For"].ToString();
        if (!string.IsNullOrWhiteSpace(forwarded))
        {
            var first = forwarded.Split(',')[0].Trim();
            if (IPAddress.TryParse(first, out var address))
                return ToIPv4String(address);
            if (IPEndPoint.TryParse(first, out var endPoint))
                return ToIPv4String(endPoint.Address);
        }

        return ToIPv4String(req.HttpContext.Connection.RemoteIpAddress);
    }

    /// <summary>
    /// True when the request comes from the auth app's own pages, or from a non-browser client.
    /// Used to stop other sites from posting to endpoints that only the auth app's own pages should call.
    /// Browsers set Sec-Fetch-Site themselves and pages can't change it. Origin is the fallback for old browsers.
    /// </summary>
    public static bool IsOwnSiteOrNonBrowser(HttpRequest req, PublicSite publicSite)
    {
        var fetchSite = req.Headers["Sec-Fetch-Site"].ToString();
        if (!string.IsNullOrEmpty(fetchSite))
            return fetchSite is "same-origin" or "none";

        var origin = req.Headers.Origin.ToString();
        return string.IsNullOrEmpty(origin) || publicSite.IsOwnOrigin(origin);
    }

    /// <summary>
    /// Access token from "X-Custom-Authorization: token {jwt}", as Hress.Org sends it, or null.
    /// Static Web Apps keeps the standard Authorization header for itself.
    /// </summary>
    public static string? GetAccessToken(HttpRequest req)
    {
        const string scheme = "token ";
        var header = req.Headers["X-Custom-Authorization"].ToString();
        return header.StartsWith(scheme, StringComparison.OrdinalIgnoreCase) ? header[scheme.Length..].Trim() : null;
    }

    /// <summary>For responses with tokens, codes or session cookies: no browser or proxy may store them.</summary>
    public static void DisableCaching(HttpRequest req)
    {
        req.HttpContext.Response.Headers.CacheControl = "no-store";
        req.HttpContext.Response.Headers.Pragma = "no-cache";
    }

    /// <summary>429 with the wait in Retry-After, rounded up to whole seconds. The same for existing and unknown users.</summary>
    public static IActionResult TooManyAttempts(HttpRequest req, TooManyAttemptsException ex)
    {
        req.HttpContext.Response.Headers.RetryAfter = ((int)Math.Ceiling(ex.RetryAfter.TotalSeconds)).ToString(CultureInfo.InvariantCulture);
        return new StatusCodeResult(StatusCodes.Status429TooManyRequests);
    }

    /// <summary>adm_User.LastLoggedInBy holds 15 characters, so a real IPv6 address doesn't fit and is stored as unknown.</summary>
    private static string ToIPv4String(IPAddress? address)
    {
        if (address == null)
            return UnknownIp;

        if (address.IsIPv4MappedToIPv6)
            return address.MapToIPv4().ToString();

        return address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? address.ToString() : UnknownIp;
    }
}
