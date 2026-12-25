using Azure;
using Azure.Data.Tables;
using Ez.Hress.Auth.DataAccess;
using Ez.Hress.Auth.Entities;
using Microsoft.Extensions.Logging;
using Moq;

namespace Ez.Hress.Auth.UnitTest.DataAccess;

public class PasswordAttemptsTableAccessTests
{
    private static readonly PasswordAttempts New = new(1, DateTimeOffset.UnixEpoch, null, null);
    private static readonly PasswordAttempts Existing = New with { Version = "tag" };

    private readonly Mock<TableClient> _table = new();
    private readonly PasswordAttemptsTableAccess _dataAccess;

    public PasswordAttemptsTableAccessTests()
    {
        _dataAccess = new PasswordAttemptsTableAccess(_table.Object, Mock.Of<ILogger<PasswordAttemptsTableAccess>>());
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
    [InlineData(true, 500)]
    [InlineData(true, 404)]
    [InlineData(true, 412)]
    [InlineData(false, 500)]
    [InlineData(false, 409)]
    public async Task Save_OtherFailure_Throws(bool isNew, int status)
    {
        SetupFailure(status);
        await Assert.ThrowsAsync<RequestFailedException>(() => _dataAccess.SavePasswordAttempts("key", isNew ? New : Existing));
    }

    [Fact]
    public async Task Get_ReturnsRowWithItsVersion()
    {
        foreach (var blockedUntil in new DateTimeOffset?[] { null, DateTimeOffset.UnixEpoch.AddMinutes(1) })
        {
            var expected = Existing with { BlockedUntil = blockedUntil };
            SetupGet(Response.FromValue(new PasswordAttemptsTableEntity("key", expected) { ETag = new ETag("tag") }, Mock.Of<Response>()));
            Assert.Equal(expected, await _dataAccess.GetPasswordAttempts("key"));
        }
    }

    [Fact]
    public async Task Get_NoRow_ReturnsNull()
    {
        SetupGet(new NotFound());
        Assert.Null(await _dataAccess.GetPasswordAttempts("key"));
    }

    [Fact]
    public async Task Delete_RemovesAnyVersion()
    {
        await _dataAccess.DeletePasswordAttempts("key");
        _table.Verify(x => x.DeleteEntityAsync("key", PasswordAttemptsTableEntity.Row, ETag.All, It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task Table_IsCreatedOnce()
    {
        SetupGet(new NotFound());
        await _dataAccess.GetPasswordAttempts("key");
        await _dataAccess.SavePasswordAttempts("key", New);
        await _dataAccess.DeletePasswordAttempts("key");
        _table.Verify(x => x.CreateIfNotExistsAsync(It.IsAny<CancellationToken>()), Times.Once);
    }

    private void SetupGet(NullableResponse<PasswordAttemptsTableEntity> response) =>
        _table.Setup(x => x.GetEntityIfExistsAsync<PasswordAttemptsTableEntity>("key", PasswordAttemptsTableEntity.Row, null, It.IsAny<CancellationToken>())).ReturnsAsync(response);

    private void SetupFailure(int status)
    {
        var failure = new RequestFailedException(status, "refused");
        _table.Setup(x => x.AddEntityAsync(It.IsAny<PasswordAttemptsTableEntity>(), It.IsAny<CancellationToken>())).ThrowsAsync(failure);
        _table.Setup(x => x.UpdateEntityAsync(It.IsAny<PasswordAttemptsTableEntity>(), It.IsAny<ETag>(), It.IsAny<TableUpdateMode>(), It.IsAny<CancellationToken>())).ThrowsAsync(failure);
    }

    private sealed class NotFound : NullableResponse<PasswordAttemptsTableEntity>
    {
        public override bool HasValue => false;
        public override PasswordAttemptsTableEntity Value => throw new InvalidOperationException();
        public override Response GetRawResponse() => Mock.Of<Response>();
    }
}
