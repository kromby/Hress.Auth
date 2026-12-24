using Ez.Hress.Auth.Entities;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Ez.Hress.Auth.FunctionsApi.OAuth;

/// <summary>One app in the <c>Ez.Hress.Auth.Clients</c> setting (a JSON array).</summary>
internal class ClientSettings
{
    [JsonPropertyName("client_id")]
    public string? ClientID { get; set; }

    [JsonPropertyName("name")]
    public string? Name { get; set; }

    [JsonPropertyName("redirect_uris")]
    public string[]? RedirectUris { get; set; }

    [JsonPropertyName("post_logout_redirect_uris")]
    public string[]? PostLogoutRedirectUris { get; set; }

    [JsonPropertyName("return_uris")]
    public string[]? ReturnUris { get; set; }

    /// <summary>Reads the setting. An empty setting means no apps. An invalid one throws.</summary>
    public static OAuthClientRegistry ParseRegistry(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
            return new OAuthClientRegistry([]);

        // Unknown names are refused so a typo in the setting is noticed.
        var options = new JsonSerializerOptions { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow };
        var clients = JsonSerializer.Deserialize<ClientSettings?[]>(json, options) ?? [];
        return new OAuthClientRegistry(clients.Select(c => c == null
            ? throw new ArgumentException("The OAuth client list has an empty entry.")
            : new OAuthClient(c.ClientID ?? string.Empty, c.Name ?? string.Empty, c.RedirectUris ?? [], c.PostLogoutRedirectUris ?? [], c.ReturnUris)));
    }
}
