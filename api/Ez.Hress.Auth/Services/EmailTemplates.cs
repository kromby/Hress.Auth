using Ez.Hress.Auth.UseCases;
using System.Net;

namespace Ez.Hress.Auth.Services;

internal static class EmailTemplates
{
    public static (string Subject, string Html, string Text) PasswordReset(string username, string link)
    {
        var minutes = (int)PasswordResetInteractor.CodeLifetime.TotalMinutes;
        var safeName = WebUtility.HtmlEncode(username);
        var safeLink = WebUtility.HtmlEncode(link);
        return (
            "Nýtt lykilorð á Hress.Org",
            $"<p>Hæ {safeName}.</p>" +
            "<p>Beðið var um nýtt lykilorð fyrir notandann þinn á Hress.Org. Smelltu á hlekkinn til að velja það:</p>" +
            $"<p><a href=\"{safeLink}\">Velja nýtt lykilorð</a></p>" +
            $"<p>Hlekkurinn virkar einu sinni og í {minutes} mínútur. Ef hann opnast ekki skaltu afrita þessa slóð í vafrann:<br>{safeLink}</p>" +
            "<p>Ef þú baðst ekki um þetta geturðu hunsað þennan póst. Lykilorðið þitt er óbreytt.</p>",
            $"Hæ {username}.\n\n" +
            $"Beðið var um nýtt lykilorð fyrir notandann þinn á Hress.Org. Opnaðu þennan hlekk til að velja það:\n{link}\n\n" +
            $"Hlekkurinn virkar einu sinni og í {minutes} mínútur.\n\n" +
            "Ef þú baðst ekki um þetta geturðu hunsað þennan póst. Lykilorðið þitt er óbreytt.");
    }

    public static (string Subject, string Html, string Text) PasswordChanged(string username) => (
        "Lykilorðinu þínu á Hress.Org var breytt",
        $"<p>Hæ {WebUtility.HtmlEncode(username)}.</p><p>Nýtt lykilorð var valið fyrir notandann þinn á Hress.Org.</p><p>Ef það varst ekki þú skaltu láta okkur vita strax.</p>",
        $"Hæ {username}.\n\nNýtt lykilorð var valið fyrir notandann þinn á Hress.Org.\n\nEf það varst ekki þú skaltu láta okkur vita strax.");
}
