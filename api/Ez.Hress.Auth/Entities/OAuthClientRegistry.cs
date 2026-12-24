namespace Ez.Hress.Auth.Entities;

/// <summary>The apps registered to use the auth service.</summary>
public class OAuthClientRegistry
{
    private readonly Dictionary<string, OAuthClient> _clients = new(StringComparer.Ordinal);

    public OAuthClientRegistry(IEnumerable<OAuthClient> clients)
    {
        foreach (var client in clients)
        {
            client.Validate();
            if (!_clients.TryAdd(client.ClientID, client))
                throw new ArgumentException($"OAuth client '{client.ClientID}' is registered more than once.");
        }
    }

    public OAuthClient? Find(string? clientID) =>
        clientID != null && _clients.TryGetValue(clientID, out var client) ? client : null;
}
