using Azure;
using Azure.Data.Tables;
using Ez.Hress.Auth.DataAccess;
using Ez.Hress.Auth.Entities;
using Microsoft.Extensions.Logging;
using Moq;

namespace Ez.Hress.Auth.UnitTest.DataAccess;

public class PasswordResetTableAccessTests
{
    private readonly Mock<TableClient> _table = new();
    private readonly PasswordResetTableAccess _dataAccess;

    public PasswordResetTableAccessTests() => _dataAccess = new PasswordResetTableAccess(_table.Object, Mock.Of<ILogger<PasswordResetTableAccess>>());

    [Fact]
    public async Task Save_ReplacesTheUsersRow()
    {
        await _dataAccess.SaveResetCode(220, new PasswordResetCode("hash", DateTimeOffset.UnixEpoch));
        _table.Verify(x => x.UpsertEntityAsync(It.Is<PasswordResetTableEntity>(e => e.PartitionKey == "220" && e.CodeHash == "hash"), TableUpdateMode.Replace, It.IsAny<CancellationToken>()), Times.Once);
    }

    [Theory]
    [InlineData(204, true)]
    [InlineData(404, false)]
    public async Task Redeem_DeletesOnlyTheVersionThatWasRead(int status, bool expected)
    {
        var response = new Mock<Response>();
        response.SetupGet(x => x.Status).Returns(status);
        _table.Setup(x => x.DeleteEntityAsync("220", PasswordResetTableEntity.Row, new ETag("tag"), It.IsAny<CancellationToken>())).ReturnsAsync(response.Object);
        Assert.Equal(expected, await _dataAccess.RedeemResetCode(220, "tag"));
    }

    [Theory]
    [InlineData(404)]
    [InlineData(412)]
    public async Task Redeem_UsedOrReplaced_ReturnsFalse(int status)
    {
        SetupFailure(status);
        Assert.False(await _dataAccess.RedeemResetCode(220, "tag"));
    }

    [Fact]
    public async Task Redeem_OtherFailure_Throws()
    {
        SetupFailure(500);
        await Assert.ThrowsAsync<RequestFailedException>(() => _dataAccess.RedeemResetCode(220, "tag"));
    }

    [Fact]
    public async Task Get_ReturnsRowWithItsVersion()
    {
        var entity = new PasswordResetTableEntity(220, new PasswordResetCode("hash", DateTimeOffset.UnixEpoch)) { ETag = new ETag("tag") };
        _table.Setup(x => x.GetEntityIfExistsAsync<PasswordResetTableEntity>("220", PasswordResetTableEntity.Row, null, It.IsAny<CancellationToken>())).ReturnsAsync(Response.FromValue(entity, Mock.Of<Response>()));
        Assert.Equal(new PasswordResetCode("hash", DateTimeOffset.UnixEpoch, "tag"), await _dataAccess.GetResetCode(220));
    }

    [Fact]
    public async Task Delete_RemovesAnyVersion()
    {
        await _dataAccess.DeleteResetCode(220);
        _table.Verify(x => x.DeleteEntityAsync("220", PasswordResetTableEntity.Row, ETag.All, It.IsAny<CancellationToken>()), Times.Once);
    }

    private void SetupFailure(int status) =>
        _table.Setup(x => x.DeleteEntityAsync(It.IsAny<string>(), It.IsAny<string>(), It.IsAny<ETag>(), It.IsAny<CancellationToken>())).ThrowsAsync(new RequestFailedException(status, "refused"));
}
