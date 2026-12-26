using Azure;
using Azure.Data.Tables;
using Ez.Hress.Auth.Entities;

namespace Ez.Hress.Auth.DataAccess;

internal class AuthorizationCodeTableEntity : ITableEntity
{
    public const string Partition = "code";

    public AuthorizationCodeTableEntity()
    {
    }

    public AuthorizationCodeTableEntity(string codeHash, AuthorizationCode code)
    {
        RowKey = codeHash;
        ClientID = code.ClientID;
        RedirectUri = code.RedirectUri;
        CodeChallenge = code.CodeChallenge;
        UserID = code.UserID;
        Expires = code.Expires;
        Stamp = code.Stamp;
    }

    public string PartitionKey { get; set; } = Partition;
    public string RowKey { get; set; } = string.Empty;
    public DateTimeOffset? Timestamp { get; set; }
    public ETag ETag { get; set; }

    public string ClientID { get; set; } = string.Empty;
    public string RedirectUri { get; set; } = string.Empty;
    public string CodeChallenge { get; set; } = string.Empty;
    public int UserID { get; set; }
    public DateTimeOffset Expires { get; set; }
    public string? Stamp { get; set; }

    public AuthorizationCode ToAuthorizationCode() => new(ClientID, RedirectUri, CodeChallenge, UserID, Expires, Stamp);
}
