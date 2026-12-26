using Microsoft.AspNetCore.Http;

namespace Ez.Hress.Auth.FunctionsApi.Login;

/// <summary>The cookie with the auth app's own login session.</summary>
internal static class SessionCookie
{
    private const string Name = "__Host-hress-session";
    private const string LoggedOut = "logged-out";

    public static string? Get(HttpRequest req) => req.Cookies[Name];

    public static void Set(HttpRequest req, string session, TimeSpan lifetime) =>
        // Browsers ignore a __Host- cookie without Secure and Path=/.
        req.HttpContext.Response.Cookies.Append(Name, session, new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Lax,
            Path = "/",
            MaxAge = lifetime,
            IsEssential = true,
        });

    /// <summary>
    /// Overwrites the cookie instead of deleting it: the live Static Web App drops the header that Cookies.Delete sends,
    /// so the session survived.
    /// </summary>
    public static void End(HttpRequest req) => Set(req, LoggedOut, TimeSpan.FromMinutes(1));
}
