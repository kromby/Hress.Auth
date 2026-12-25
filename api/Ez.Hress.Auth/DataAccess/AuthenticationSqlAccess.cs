using Ez.Hress.Auth.Entities;
using Ez.Hress.Auth.UseCases;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Logging;

namespace Ez.Hress.Auth.DataAccess;

public class AuthenticationSqlAccess : IAuthenticationDataAccess
{
    private const string _class = nameof(AuthenticationSqlAccess);
    private readonly string _connectionString;
    private readonly ILogger<AuthenticationSqlAccess> _log;

    public AuthenticationSqlAccess(DbConnectionInfo connectionInfo, ILogger<AuthenticationSqlAccess> log)
    {
        _connectionString = connectionInfo.ConnectionString;
        _log = log;
    }

    public async Task<UserCredentials?> GetUserByUsername(string username)
    {
        _log.LogInformation("[{Class}.{Method}] Getting user by username", _class, nameof(GetUserByUsername));
        const string sql = "SELECT Id, Username, ApiPassword FROM adm_User WHERE Username = @username";

        await using var connection = new SqlConnection(_connectionString);
        await connection.OpenAsync();
        await using var command = new SqlCommand(sql, connection);
        command.Parameters.AddWithValue("@username", username);

        await using var reader = await command.ExecuteReaderAsync();
        if (!await reader.ReadAsync())
            return null;

        return new UserCredentials(reader.GetInt32(0), reader.GetString(1), reader.IsDBNull(2) ? null : reader.GetString(2));
    }

    public async Task<int> RedeemMagicCode(string code)
    {
        // Mark the code used and read its user in one statement, so a code can only be redeemed once
        // even with parallel requests. OUTPUT ... INTO a table variable works whether or not the table has triggers.
        const string sql = @"DECLARE @redeemed TABLE (UserID int);
                        UPDATE  adm_MagicCode
                        SET     DeletedBy = InsertedBy
                        OUTPUT  inserted.InsertedBy INTO @redeemed
                        WHERE   Code = @code
                            AND Deleted > GetDate()
                            AND DeletedBy IS NULL;
                        SELECT TOP 1 UserID FROM @redeemed;";

        await using var connection = new SqlConnection(_connectionString);
        await connection.OpenAsync();
        await using var command = new SqlCommand(sql, connection);
        command.Parameters.AddWithValue("@code", code);

        var result = await command.ExecuteScalarAsync();
        return result is null or DBNull ? 0 : Convert.ToInt32(result, System.Globalization.CultureInfo.InvariantCulture);
    }

    public async Task SaveLoginInformation(int userID, string ipAddress)
    {
        const string sql = @"UPDATE adm_User
                SET LastLoggedIn = GetDate(),
                    LastLoggedInBy = @ipAddress,
                    LoginCount = LoginCount + 1,
                    IsOnline = 1
            WHERE Id = @userID";

        await using var connection = new SqlConnection(_connectionString);
        await connection.OpenAsync();
        await using var command = new SqlCommand(sql, connection);
        command.Parameters.AddWithValue("@userID", userID);
        command.Parameters.AddWithValue("@ipAddress", ipAddress);

        _ = await command.ExecuteNonQueryAsync();
    }

    public async Task<UserCredentials?> GetUserByID(int userID)
    {
        const string sql = "SELECT Id, Username, ApiPassword FROM adm_User WHERE Id = @userID";

        await using var connection = new SqlConnection(_connectionString);
        await connection.OpenAsync();
        await using var command = new SqlCommand(sql, connection);
        command.Parameters.AddWithValue("@userID", userID);

        await using var reader = await command.ExecuteReaderAsync();
        if (!await reader.ReadAsync())
            return null;

        return new UserCredentials(reader.GetInt32(0), reader.GetString(1), reader.IsDBNull(2) ? null : reader.GetString(2));
    }

    public async Task<bool> SavePassword(int userID, string currentHash, string newHash)
    {
        const string sql = "UPDATE adm_User SET ApiPassword = @newHash WHERE Id = @userID AND ApiPassword = @currentHash";

        await using var connection = new SqlConnection(_connectionString);
        await connection.OpenAsync();
        await using var command = new SqlCommand(sql, connection);
        command.Parameters.AddWithValue("@userID", userID);
        command.Parameters.AddWithValue("@currentHash", currentHash);
        command.Parameters.AddWithValue("@newHash", newHash);

        return await command.ExecuteNonQueryAsync() > 0;
    }

    public async Task SaveMagicCode(int userID, string code, TimeSpan lifetime)
    {
        // Expiry uses the database clock, because that is what the code is checked against, here and on the old site.
        const string sql = @"INSERT INTO adm_MagicCode (Code, InsertedBy, Deleted)
                        VALUES (@code, @userID, DATEADD(second, @seconds, GetDate()))";

        await using var connection = new SqlConnection(_connectionString);
        await connection.OpenAsync();
        await using var command = new SqlCommand(sql, connection);
        command.Parameters.AddWithValue("@code", code);
        command.Parameters.AddWithValue("@userID", userID);
        command.Parameters.AddWithValue("@seconds", (int)lifetime.TotalSeconds);

        if (await command.ExecuteNonQueryAsync() == 0)
            throw new InvalidOperationException("Magic code was not saved.");
    }
}
