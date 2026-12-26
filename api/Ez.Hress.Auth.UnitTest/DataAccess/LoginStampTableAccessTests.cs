using Azure;
using Azure.Data.Tables;
using Ez.Hress.Auth.DataAccess;
using Moq;

namespace Ez.Hress.Auth.UnitTest.DataAccess;

public class LoginStampTableAccessTests
{
    private readonly Mock<TableClient> _table = new();
    private readonly LoginStampTableAccess _dataAccess;

    public LoginStampTableAccessTests() => _dataAccess = new LoginStampTableAccess(_table.Object);

    [Fact]
    public async Task Save_ReplacesTheUsersRow()
    {
        await _dataAccess.SaveLoginStamp(220, "new");
        _table.Verify(x => x.UpsertEntityAsync(It.Is<LoginStampTableEntity>(e => e.PartitionKey == "220" && e.RowKey == LoginStampTableEntity.Row && e.Stamp == "new"), TableUpdateMode.Replace, It.IsAny<CancellationToken>()), Times.Once);
    }

    [Theory]
    [InlineData(true, "saved")]
    [InlineData(false, null)]
    public async Task Get_ReturnsStampOrNull(bool exists, string? expected)
    {
        NullableResponse<LoginStampTableEntity> response = exists ? Response.FromValue(new LoginStampTableEntity(220, "saved"), Mock.Of<Response>()) : new NotFound();
        _table.Setup(x => x.GetEntityIfExistsAsync<LoginStampTableEntity>("220", LoginStampTableEntity.Row, null, It.IsAny<CancellationToken>())).ReturnsAsync(response);
        Assert.Equal(expected, await _dataAccess.GetLoginStamp(220));
    }

    private sealed class NotFound : NullableResponse<LoginStampTableEntity>
    {
        public override bool HasValue => false;
        public override LoginStampTableEntity Value => throw new InvalidOperationException();
        public override Response GetRawResponse() => Mock.Of<Response>();
    }
}
