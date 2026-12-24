using System.Text.Json.Serialization;

namespace Ez.Hress.Auth.FunctionsApi.OAuth;

public record TokenResponse(
    [property: JsonPropertyName("access_token")] string AccessToken,
    [property: JsonPropertyName("token_type")] string TokenType,
    [property: JsonPropertyName("expires_in")] int ExpiresIn);

public record TokenErrorResponse([property: JsonPropertyName("error")] string Error);
