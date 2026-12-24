using Ez.Hress.Auth.FunctionsApi.OAuth;
using System.Text.Json;

namespace Ez.Hress.Auth.UnitTest.FunctionsApi;

public class ClientSettingsTests
{
    private static string Client(string uri = "https://a.example/cb", string id = "app") =>
        $$"""{"client_id":"{{id}}","name":"App","redirect_uris":["{{uri}}"],"post_logout_redirect_uris":["https://a.example/"],"return_uris":["https://a.example/profile"]}""";

    [Fact]
    public void ParseRegistry_ReadsClients()
    {
        var client = ClientSettings.ParseRegistry($"[{Client()}]").Find("app")!;
        Assert.Equal("App", client.Name);
        Assert.Equal(["https://a.example/cb"], client.RedirectUris);
        Assert.Equal(["https://a.example/"], client.PostLogoutRedirectUris);
        Assert.Equal(["https://a.example/profile"], client.ReturnUris);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("[]")]
    public void ParseRegistry_Empty_HasNoClients(string? json)
    {
        Assert.Null(ClientSettings.ParseRegistry(json).Find("app"));
    }

    [Theory]
    [InlineData("http://localhost:3000/cb", true)]
    [InlineData("http://a.example/cb", false)]
    [InlineData("https://a.example/cb#x", false)]
    [InlineData("https://user@a.example/cb", false)]
    [InlineData("/cb", false)]
    [InlineData(" https://a.example/cb", false)]
    [InlineData("https://a.example/cb ", false)]
    [InlineData("https://a.example/c b", false)]
    [InlineData("javascript:alert(1)", false)]
    [InlineData("", false)]
    public void ParseRegistry_ChecksRedirectUris(string uri, bool valid)
    {
        var ex = Record.Exception(() => ClientSettings.ParseRegistry($"[{Client(uri)}]"));
        if (valid)
            Assert.Null(ex);
        else
            Assert.IsType<ArgumentException>(ex);
    }

    [Fact]
    public void ParseRegistry_SameClientTwice_Throws()
    {
        Assert.Throws<ArgumentException>(() => ClientSettings.ParseRegistry($"[{Client()},{Client()}]"));
    }

    [Fact]
    public void ParseRegistry_WithoutOptionalAddresses_ReadsClient()
    {
        var client = ClientSettings.ParseRegistry("""[{"client_id":"app","name":"App","redirect_uris":["https://a.example/cb"]}]""").Find("app")!;
        Assert.Empty(client.PostLogoutRedirectUris);
        Assert.Empty(client.ReturnUris);
    }

    [Theory]
    [InlineData("[null]")]
    [InlineData("""[{"client_id":"app","name":"App"}]""")]
    [InlineData("""[{"client_id":"app","name":"App","redirect_uris":["https://a.example/cb"],"return_uris":["http://a.example/"]}]""")]
    [InlineData("""[{"name":"App","redirect_uris":["https://a.example/cb"]}]""")]
    public void ParseRegistry_MissingValue_Throws(string json)
    {
        Assert.Throws<ArgumentException>(() => ClientSettings.ParseRegistry(json));
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("""[{"client_id":"app","name":"App","redirect_uri":["https://a.example/cb"]}]""")]
    public void ParseRegistry_InvalidJsonOrTypo_Throws(string json)
    {
        Assert.Throws<JsonException>(() => ClientSettings.ParseRegistry(json));
    }
}
