using Ez.Hress.Auth.Entities;
using Ez.Hress.Auth.FunctionsApi;
using Microsoft.AspNetCore.Http;
using System.Net;

namespace Ez.Hress.Auth.UnitTest.FunctionsApi;

public class RequestUtilTests
{
    private static readonly PublicSite Site = new("https://auth.example/");

    [Theory]
    [InlineData(1, "1")]
    [InlineData(30000, "30")]
    [InlineData(30100, "31")]
    public void TooManyAttempts_RoundsWaitUp(int milliseconds, string expected)
    {
        var request = new DefaultHttpContext().Request;
        RequestUtil.TooManyAttempts(request, new TooManyAttemptsException(TimeSpan.FromMilliseconds(milliseconds)));
        Assert.Equal(expected, request.HttpContext.Response.Headers.RetryAfter.ToString());
    }

    [Theory]
    [InlineData("1.2.3.4", "1.2.3.4")]
    [InlineData("1.2.3.4:5678", "1.2.3.4")]
    [InlineData("1.2.3.4, 10.0.0.1", "1.2.3.4")]
    [InlineData("::ffff:1.2.3.4", "1.2.3.4")]
    [InlineData("2001:db8::1", "0.0.0.0")]
    [InlineData("[2001:db8::1]:443", "0.0.0.0")]
    [InlineData("garbage", "9.9.9.9")]
    [InlineData(null, "9.9.9.9")]
    public void GetClientIp_ReturnsIPv4OrUnknown(string? forwardedFor, string expected)
    {
        var context = new DefaultHttpContext();
        context.Connection.RemoteIpAddress = IPAddress.Parse("9.9.9.9");
        if (forwardedFor != null)
            context.Request.Headers["X-Forwarded-For"] = forwardedFor;

        Assert.Equal(expected, RequestUtil.GetClientIp(context.Request));
    }

    [Fact]
    public void GetClientIp_NoAddress_ReturnsUnknown()
    {
        Assert.Equal("0.0.0.0", RequestUtil.GetClientIp(new DefaultHttpContext().Request));
    }

    [Theory]
    // Browsers that send Sec-Fetch-Site: it decides, whatever Origin says.
    [InlineData("same-origin", "https://auth.example", true)]
    [InlineData("none", null, true)]
    [InlineData("same-site", "https://auth.example", false)]
    [InlineData("cross-site", "https://evil.example", false)]
    [InlineData("cross-site", null, false)]
    // Fallback: Origin must be our own address, scheme included.
    [InlineData(null, "https://auth.example", true)]
    [InlineData(null, "http://auth.example", false)]
    [InlineData(null, "https://auth.example.evil.example", false)]
    [InlineData(null, "null", false)]
    // Non-browser client.
    [InlineData(null, null, true)]
    public void IsOwnSiteOrNonBrowser_ChecksCaller(string? fetchSite, string? origin, bool expected)
    {
        Assert.Equal(expected, RequestUtil.IsOwnSiteOrNonBrowser(Request(fetchSite, origin), Site));
    }

    [Fact]
    public void IsOwnSiteOrNonBrowser_IgnoresHostHeaders()
    {
        var request = Request(null, "https://evil.example");
        request.Host = new HostString("evil.example");
        request.Headers["X-Forwarded-Host"] = "evil.example";

        Assert.False(RequestUtil.IsOwnSiteOrNonBrowser(request, Site));
    }

    [Fact]
    public void IsOwnSiteOrNonBrowser_NoConfiguredSite_RefusesUnknownOrigin()
    {
        Assert.False(RequestUtil.IsOwnSiteOrNonBrowser(Request(null, "https://auth.example"), new PublicSite(null)));
    }

    private static HttpRequest Request(string? fetchSite, string? origin)
    {
        var request = new DefaultHttpContext().Request;
        if (fetchSite != null)
            request.Headers["Sec-Fetch-Site"] = fetchSite;
        if (origin != null)
            request.Headers.Origin = origin;
        return request;
    }
}
