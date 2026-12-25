using System.Text;

namespace Ez.Hress.Auth.UseCases;

/// <summary>
/// One form for all accepted spellings of a username. Password attempts are counted by it, and a login is only accepted when
/// the typed and stored usernames have the same form. SQL Server alone can't decide: it accepts spellings that would each get
/// their own count, and counting by what it finds would show which usernames exist.
/// </summary>
public static class UsernameNormalizer
{
    /// <summary>Ignores case, spaces at the end and the difference between compatible characters, such as full-width letters.</summary>
    public static string Normalize(string username)
    {
        try
        {
            return username.Normalize(NormalizationForm.FormKC).TrimEnd().ToUpperInvariant();
        }
        catch (ArgumentException)
        {
            // Not valid Unicode, e.g. half of an emoji.
            return username;
        }
    }

    public static bool AreSame(string first, string second) => string.Equals(Normalize(first), Normalize(second), StringComparison.Ordinal);
}
