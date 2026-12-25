using Azure;
using Azure.Data.Tables;
using Ez.Hress.Auth.DataAccess;
using Ez.Hress.Auth.Entities;
using Moq;

namespace Ez.Hress.Auth.UnitTest.DataAccess;

public class PasswordAttemptsTableAccessTests
{
    private static readonly PasswordAttempts New = new(1, DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch, null);
    private static readonly PasswordAttempts Existing = New with { Version = "tag" };

    private readonly Mock<TableClient> _table = new();
    private readonly PasswordAttemptsTableAccess _dataAccess;

    public PasswordAttemptsTableAccessTests()
    {
        _dataAccess = new PasswordAttemptsTableAccess(_table.Object);
    }

    [Fact]
    public async Task Save_New_AddsRow()
    {
        Assert.True(await _dataAccess.SavePasswordAttempts("key", New));
        _table.Verify(x => x.AddEntityAsync(It.Is<PasswordAttemptsTableEntity>(e => e.PartitionKey == "key" && e.Count == 1), It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task Save_Existing_ReplacesOnlyTheVersionThatWasRead()
    {
        Assert.True(await _dataAccess.SavePasswordAttempts("key", Existing));
        _table.Verify(x => x.UpdateEntityAsync(It.IsAny<PasswordAttemptsTableEntity>(), new ETag("tag"), TableUpdateMode.Replace, It.IsAny<CancellationToken>()), Times.Once);
    }

    [Theory]
    [InlineData(true, 409)]
    [InlineData(false, 412)]
    [InlineData(false, 404)]
    public async Task Save_AnotherRequestWasFirst_ReturnsFalse(bool isNew, int status)
    {
        SetupFailure(status);
        Assert.False(await _dataAccess.SavePasswordAttempts("key", isNew ? New : Existing));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Save_StorageFails_Throws(bool isNew)
    {
        SetupFailure(500);
        await Assert.ThrowsAsync<RequestFailedException>(() => _dataAccess.SavePasswordAttempts("key", isNew ? New : Existing));
    }

    private void SetupFailure(int status)
    {
        var failure = new RequestFailedException(status, "refused");
        _table.Setup(x => x.AddEntityAsync(It.IsAny<PasswordAttemptsTableEntity>(), It.IsAny<CancellationToken>())).ThrowsAsync(failure);
        _table.Setup(x => x.UpdateEntityAsync(It.IsAny<PasswordAttemptsTableEntity>(), It.IsAny<ETag>(), It.IsAny<TableUpdateMode>(), It.IsAny<CancellationToken>())).ThrowsAsync(failure);
    }
}
