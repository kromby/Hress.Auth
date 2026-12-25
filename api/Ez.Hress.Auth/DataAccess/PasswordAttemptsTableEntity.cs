using Azure;
using Azure.Data.Tables;
using Ez.Hress.Auth.Entities;

namespace Ez.Hress.Auth.DataAccess;

internal class PasswordAttemptsTableEntity : ITableEntity
{
    public const string Row = "attempts";

    public PasswordAttemptsTableEntity()
    {
    }

    public PasswordAttemptsTableEntity(string key, PasswordAttempts attempts)
    {
        PartitionKey = key;
        Count = attempts.Count;
        LastAttempt = attempts.LastAttempt;
        BlockedUntil = attempts.BlockedUntil;
    }

    public string PartitionKey { get; set; } = string.Empty;
    public string RowKey { get; set; } = Row;
    public DateTimeOffset? Timestamp { get; set; }
    public ETag ETag { get; set; }

    public int Count { get; set; }
    public DateTimeOffset LastAttempt { get; set; }
    public DateTimeOffset? BlockedUntil { get; set; }

    public PasswordAttempts ToPasswordAttempts() => new(Count, LastAttempt, BlockedUntil, ETag.ToString());
}
