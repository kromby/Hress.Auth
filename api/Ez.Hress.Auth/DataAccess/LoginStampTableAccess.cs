using Azure.Data.Tables;
using Ez.Hress.Auth.Entities;
using Ez.Hress.Auth.UseCases;

namespace Ez.Hress.Auth.DataAccess;

public class LoginStampTableAccess : ILoginStampDataAccess
{
    private readonly TableClient _tableClient;
    private readonly EnsureCreatedOnce _ensureCreated;

    public LoginStampTableAccess(BlobConnectionInfo connectionInfo)
        : this(new TableClient(connectionInfo.ConnectionString, "LoginStamps"))
    {
    }

    internal LoginStampTableAccess(TableClient tableClient)
    {
        _tableClient = tableClient;
        _ensureCreated = new EnsureCreatedOnce(() => _tableClient.CreateIfNotExistsAsync());
    }

    public async Task<string?> GetLoginStamp(int userID)
    {
        await _ensureCreated.RunAsync();
        var found = await _tableClient.GetEntityIfExistsAsync<LoginStampTableEntity>(LoginStampTableEntity.Key(userID), LoginStampTableEntity.Row);
        return found.HasValue ? found.Value!.Stamp : null;
    }

    public async Task SaveLoginStamp(int userID, string stamp)
    {
        await _ensureCreated.RunAsync();
        await _tableClient.UpsertEntityAsync(new LoginStampTableEntity(userID, stamp), TableUpdateMode.Replace);
    }
}
