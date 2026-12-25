using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

namespace Ez.Hress.Auth.FunctionsApi;

/// <summary>Page for a request that can't be trusted enough to send the user anywhere. Fixed text: nothing from the request is shown.</summary>
internal static class ErrorPage
{
    public static IActionResult InvalidRequest() => new ContentResult
    {
        StatusCode = StatusCodes.Status400BadRequest,
        ContentType = "text/html; charset=utf-8",
        Content = """
            <!doctype html>
            <html lang="is">
            <head>
              <meta charset="utf-8">
              <meta name="viewport" content="width=device-width, initial-scale=1">
              <title>Ógild beiðni | Hress</title>
              <link rel="icon" href="/favicon.ico">
              <link rel="stylesheet" href="/site.css">
            </head>
            <body>
              <main>
                <header class="brand">
                  <img src="/images/logo.png" alt="" width="72" height="72">
                  <div>
                    <p class="name">Hress.Org</p>
                    <p>þar sem hressleikinn býr</p>
                  </div>
                </header>
                <section>
                  <h1>Ógild beiðni</h1>
                  <p>Þessi hlekkur er ekki gildur. Farðu aftur á síðuna sem þú komst frá og reyndu aftur.</p>
                </section>
              </main>
            </body>
            </html>
            """,
    };
}
