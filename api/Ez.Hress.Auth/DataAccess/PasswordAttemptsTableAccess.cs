using Azure;
using Azure.Data.Tables;
using Ez.Hress.Auth.Entities;
using Ez.Hress.Auth.UseCases;
using Microsoft.Extensions.Logging;

namespace Ez.Hress.Auth.DataAccess;

public class PasswordAttemptsTableAccess : IPasswordAttemptsDataAccess
{
    private const string _class = nameof(PasswordAttemptsTableAccess);
    private readonly TableClient _tableClient;
    private readonly EnsureCreatedOnce _ensureCreated;
    private readonly ILogger<PasswordAttemptsTableAccess> _log;

    public PasswordAttemptsTableAccess(BlobConnectionInfo connectionInfo, ILogger<PasswordAttemptsTableAccess> log)
        : this(new TableClient(connectionInfo.ConnectionString, "PasswordAttempts"), log)
    {
    }

    internal PasswordAttemptsTableAccess(TableClient tableClient, ILogger<PasswordAttemptsTableAccess> log)
    {
        _tableClient = tableClient;
        _ensureCreated = new EnsureCreatedOnce(() => _tableClient.CreateIfNotExistsAsync());
        _log = log;
    }

    public async Task<PasswordAttempts?> GetPasswordAttempts(string key)
    {
        await _ensureCreated.RunAsync();
        var found = await _tableClient.GetEntityIfExistsAsync<PasswordAttemptsTableEntity>(key, PasswordAttemptsTableEntity.Row);
        return found.HasValue ? found.Value!.ToPasswordAttempts() : null;
    }

    public async Task<bool> SavePasswordAttempts(string key, PasswordAttempts attempts)
    {
        await _ensureCreated.RunAsync();
        var entity = new PasswordAttemptsTableEntity(key, attempts);
        try
        {
            if (attempts.Version == null)
                await _tableClient.AddEntityAsync(entity);
            else
                await _tableClient.UpdateEntityAsync(entity, new ETag(attempts.Version), TableUpdateMode.Replace);
            return true;
        }
        catch (RequestFailedException ex) when (attempts.Version == null ? ex.Status == 409 : ex.Status is 404 or 412)
        {
            _log.LogInformation("[{Class}.{Method}] Another request added, changed or deleted the row first.", _class, nameof(SavePasswordAttempts));
            return false;
        }
    }

    public async Task DeletePasswordAttempts(string key)
    {
        await _ensureCreated.RunAsync();
        await _tableClient.DeleteEntityAsync(key, PasswordAttemptsTableEntity.Row, ETag.All);
    }
}
