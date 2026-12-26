using Azure;
using Azure.Data.Tables;
using Ez.Hress.Auth.Entities;
using System.Globalization;

namespace Ez.Hress.Auth.DataAccess;

/// <summary>One row per user, so a new code replaces the earlier one.</summary>
internal class PasswordResetTableEntity : ITableEntity
{
    public const string Row = "reset";

    public PasswordResetTableEntity()
    {
    }

    public PasswordResetTableEntity(int userID, PasswordResetCode code)
    {
        PartitionKey = Key(userID);
        CodeHash = code.CodeHash;
        ExpiresAt = code.ExpiresAt;
    }

    public string PartitionKey { get; set; } = string.Empty;
    public string RowKey { get; set; } = Row;
    public DateTimeOffset? Timestamp { get; set; }
    public ETag ETag { get; set; }

    public string CodeHash { get; set; } = string.Empty;
    public DateTimeOffset ExpiresAt { get; set; }

    public static string Key(int userID) => userID.ToString(CultureInfo.InvariantCulture);

    public PasswordResetCode ToPasswordResetCode() => new(CodeHash, ExpiresAt, ETag.ToString());
}
