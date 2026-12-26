using Azure;
using Azure.Data.Tables;
using System.Globalization;

namespace Ez.Hress.Auth.DataAccess;

/// <summary>One row per user.</summary>
internal class LoginStampTableEntity : ITableEntity
{
    public const string Row = "stamp";

    public LoginStampTableEntity()
    {
    }

    public LoginStampTableEntity(int userID, string stamp)
    {
        PartitionKey = Key(userID);
        Stamp = stamp;
    }

    public string PartitionKey { get; set; } = string.Empty;
    public string RowKey { get; set; } = Row;
    public DateTimeOffset? Timestamp { get; set; }
    public ETag ETag { get; set; }

    public string Stamp { get; set; } = string.Empty;

    public static string Key(int userID) => userID.ToString(CultureInfo.InvariantCulture);
}
