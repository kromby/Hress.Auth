using Azure;
using Azure.Data.Tables;
using Ez.Hress.Auth.Entities;
using Ez.Hress.Auth.UseCases;
using Microsoft.Extensions.Logging;

namespace Ez.Hress.Auth.DataAccess;

public class PasswordResetTableAccess : IPasswordResetDataAccess
{
    private const string _class = nameof(PasswordResetTableAccess);
    private readonly TableClient _tableClient;
    private readonly EnsureCreatedOnce _ensureCreated;
    private readonly ILogger<PasswordResetTableAccess> _log;

    public PasswordResetTableAccess(BlobConnectionInfo connectionInfo, ILogger<PasswordResetTableAccess> log)
        : this(new TableClient(connectionInfo.ConnectionString, "PasswordResets"), log)
    {
    }

    internal PasswordResetTableAccess(TableClient tableClient, ILogger<PasswordResetTableAccess> log)
    {
        _tableClient = tableClient;
        _ensureCreated = new EnsureCreatedOnce(() => _tableClient.CreateIfNotExistsAsync());
        _log = log;
    }

    public async Task SaveResetCode(int userID, PasswordResetCode code)
    {
        await _ensureCreated.RunAsync();
        await _tableClient.UpsertEntityAsync(new PasswordResetTableEntity(userID, code), TableUpdateMode.Replace);
    }

    public async Task<PasswordResetCode?> GetResetCode(int userID)
    {
        await _ensureCreated.RunAsync();
        var found = await _tableClient.GetEntityIfExistsAsync<PasswordResetTableEntity>(PasswordResetTableEntity.Key(userID), PasswordResetTableEntity.Row);
        return found.HasValue ? found.Value!.ToPasswordResetCode() : null;
    }

    public async Task<bool> RedeemResetCode(int userID, string version)
    {
        await _ensureCreated.RunAsync();
        try
        {
            // The SDK doesn't throw on 404 when deleting, so the status has to be checked.
            var response = await _tableClient.DeleteEntityAsync(PasswordResetTableEntity.Key(userID), PasswordResetTableEntity.Row, new ETag(version));
            return response.Status != 404;
        }
        catch (RequestFailedException ex) when (ex.Status is 404 or 412)
        {
            _log.LogInformation("[{Class}.{Method}] Another request used or replaced the code first.", _class, nameof(RedeemResetCode));
            return false;
        }
    }

    public async Task DeleteResetCode(int userID)
    {
        await _ensureCreated.RunAsync();
        await _tableClient.DeleteEntityAsync(PasswordResetTableEntity.Key(userID), PasswordResetTableEntity.Row, ETag.All);
    }
}
