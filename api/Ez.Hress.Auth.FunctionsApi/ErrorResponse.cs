using System.Text.Json.Serialization;

namespace Ez.Hress.Auth.FunctionsApi;

/// <summary>An error code for the caller to act on, in the form OAuth uses (RFC 6749 §5.2).</summary>
public record ErrorResponse([property: JsonPropertyName("error")] string Error);
