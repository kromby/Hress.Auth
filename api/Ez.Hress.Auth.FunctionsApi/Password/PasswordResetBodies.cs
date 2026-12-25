using System.Text.Json.Serialization;

namespace Ez.Hress.Auth.FunctionsApi.Password;

public class ForgotPasswordBody
{
    public string? User { get; set; }

    /// <summary>The app the user came from, if any.</summary>
    [JsonPropertyName("client_id")]
    public string? ClientID { get; set; }
}

public class ResetPasswordBody
{
    public string? Code { get; set; }
    public string? NewPassword { get; set; }
}
