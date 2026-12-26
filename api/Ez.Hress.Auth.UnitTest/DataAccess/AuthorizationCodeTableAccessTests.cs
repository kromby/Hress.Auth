using Azure;
using Azure.Data.Tables;
using Ez.Hress.Auth.DataAccess;
using Ez.Hress.Auth.Entities;
using Microsoft.Extensions.Logging;
using Moq;

namespace Ez.Hress.Auth.UnitTest.DataAccess;

public class AuthorizationCodeTableAccessTests
{
    private static readonly AuthorizationCode Code = new("app", "https://a.example/cb", "challenge", 220, DateTimeOffset.UnixEpoch, "stamp");
    private static readonly ETag Tag = new("tag");

    private readonly Mock<TableClient> _table = new();
    private readonly AuthorizationCodeTableAccess _dataAccess;

    public AuthorizationCodeTableAccessTests()
    {
        _dataAccess = new AuthorizationCodeTableAccess(_table.Object, Mock.Of<ILogger<AuthorizationCodeTableAccess>>());
    }

    [Fact]
    public async Task Take_DeletedByThisRequest_ReturnsCode()
    {
        SetupFound();
        SetupDelete().ReturnsAsync(ResponseWith(204));
        Assert.Equal(Code, await _dataAccess.TakeAuthorizationCode("hash"));
    }

    [Fact]
    public async Task Take_AlreadyDeletedByAnotherRequest_ReturnsNull()
    {
        // The SDK returns 404 here instead of throwing. Treating that as success would let two requests use one code.
        SetupFound();
        SetupDelete().ReturnsAsync(ResponseWith(404));
        Assert.Null(await _dataAccess.TakeAuthorizationCode("hash"));
    }

    [Theory]
    [InlineData(404)]
    [InlineData(412)]
    public async Task Take_DeleteRefused_ReturnsNull(int status)
    {
        SetupFound();
        SetupDelete().ThrowsAsync(new RequestFailedException(status, "refused"));
        Assert.Null(await _dataAccess.TakeAuthorizationCode("hash"));
    }

    [Fact]
    public async Task Take_StorageFails_Throws()
    {
        SetupFound();
        SetupDelete().ThrowsAsync(new RequestFailedException(500, "broken"));
        await Assert.ThrowsAsync<RequestFailedException>(() => _dataAccess.TakeAuthorizationCode("hash"));
    }

    [Fact]
    public async Task Take_UnknownCode_ReturnsNullWithoutDeleting()
    {
        SetupGet(new NotFound());
        Assert.Null(await _dataAccess.TakeAuthorizationCode("hash"));
        _table.Verify(x => x.DeleteEntityAsync(It.IsAny<string>(), It.IsAny<string>(), It.IsAny<ETag>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task Table_IsCreatedOnce()
    {
        SetupGet(new NotFound());
        await _dataAccess.SaveAuthorizationCode("hash", Code);
        await _dataAccess.SaveAuthorizationCode("hash2", Code);
        await _dataAccess.TakeAuthorizationCode("hash");
        _table.Verify(x => x.CreateIfNotExistsAsync(It.IsAny<CancellationToken>()), Times.Once);
    }

    private void SetupFound() =>
        SetupGet(Response.FromValue(new AuthorizationCodeTableEntity("hash", Code) { ETag = Tag }, ResponseWith(200)));

    private void SetupGet(NullableResponse<AuthorizationCodeTableEntity> response) =>
        _table.Setup(x => x.GetEntityIfExistsAsync<AuthorizationCodeTableEntity>("code", "hash", null, It.IsAny<CancellationToken>())).ReturnsAsync(response);

    // Only matches when the ETag that was read is sent with the delete.
    private Moq.Language.Flow.ISetup<TableClient, Task<Response>> SetupDelete() =>
        _table.Setup(x => x.DeleteEntityAsync("code", "hash", Tag, It.IsAny<CancellationToken>()));

    private static Response ResponseWith(int status)
    {
        var response = new Mock<Response>();
        response.SetupGet(x => x.Status).Returns(status);
        return response.Object;
    }

    private sealed class NotFound : NullableResponse<AuthorizationCodeTableEntity>
    {
        public override bool HasValue => false;
        public override AuthorizationCodeTableEntity Value => throw new InvalidOperationException();
        public override Response GetRawResponse() => ResponseWith(404);
    }
}
