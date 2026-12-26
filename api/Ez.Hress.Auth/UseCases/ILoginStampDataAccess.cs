namespace Ez.Hress.Auth.UseCases;

public interface ILoginStampDataAccess
{
    /// <summary>The user's current login stamp, or null when the user has never had one.</summary>
    Task<string?> GetLoginStamp(int userID);

    Task SaveLoginStamp(int userID, string stamp);
}
