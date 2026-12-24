using Azure;
using Azure.Data.Tables;
using Ez.Hress.Auth.Entities;
using Ez.Hress.Auth.UseCases;
using Microsoft.Extensions.Logging;

namespace Ez.Hress.Auth.DataAccess;

public class AuthorizationCodeTableAccess : IAuthorizationCodeDataAccess
{
    private const string _class = nameof(AuthorizationCodeTableAccess);
    private readonly TableClient _tableClient;
    private readonly EnsureCreatedOnce _ensureCreated;
    private readonly ILogger<AuthorizationCodeTableAccess> _log;

    public AuthorizationCodeTableAccess(BlobConnectionInfo connectionInfo, ILogger<AuthorizationCodeTableAccess> log)
        : this(new TableClient(connectionInfo.ConnectionString, "AuthorizationCodes"), log)
    {
    }

    internal AuthorizationCodeTableAccess(TableClient tableClient, ILogger<AuthorizationCodeTableAccess> log)
    {
        _tableClient = tableClient;
        _ensureCreated = new EnsureCreatedOnce(() => _tableClient.CreateIfNotExistsAsync());
        _log = log;
    }

    public async Task SaveAuthorizationCode(string codeHash, AuthorizationCode authorizationCode)
    {
        await _ensureCreated.RunAsync();
        await _tableClient.AddEntityAsync(new AuthorizationCodeTableEntity(codeHash, authorizationCode));
    }

    public async Task<AuthorizationCode?> TakeAuthorizationCode(string codeHash)
    {
        await _ensureCreated.RunAsync();

        var found = await _tableClient.GetEntityIfExistsAsync<AuthorizationCodeTableEntity>(AuthorizationCodeTableEntity.Partition, codeHash);
        if (!found.HasValue)
            return null;

        var entity = found.Value!;
        try
        {
            // The delete decides who gets the code. The SDK does not throw when the row is already gone:
            // it returns 404, so the status must be checked or two parallel requests could both succeed.
            using var response = await _tableClient.DeleteEntityAsync(entity.PartitionKey, entity.RowKey, entity.ETag);
            if (response.Status == 204)
                return entity.ToAuthorizationCode();
        }
        catch (RequestFailedException ex) when (ex.Status is 404 or 412)
        {
            // Another request took it first.
        }

        _log.LogWarning("[{Class}.{Method}] Code was taken by a parallel request.", _class, nameof(TakeAuthorizationCode));
        return null;
    }
}
