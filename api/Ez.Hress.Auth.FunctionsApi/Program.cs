using Azure.Communication.Email;
using Ez.Hress.Auth.DataAccess;
using Ez.Hress.Auth.Entities;
using Ez.Hress.Auth.UseCases;
using Ez.Hress.Auth.FunctionsApi;
using Ez.Hress.Auth.FunctionsApi.OAuth;
using Ez.Hress.Auth.Services;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

var config = new ConfigurationBuilder()
    .AddJsonFile("host.json", optional: true)
    .AddEnvironmentVariables()
    .Build();

var corsPolicy = CorsPolicy.FromSetting(config["Ez.Hress.Auth.AllowedOrigins"]);
var publicSite = new PublicSite(config["Ez.Hress.Auth.PublicOrigin"]);
var dbConnectionInfo = new DbConnectionInfo(config["Ez.Hress.Database.ConnectionString"] ?? string.Empty);
var blobConnectionInfo = new BlobConnectionInfo(config["Ez.Hress.Auth.Storage.ConnectionString"] ?? string.Empty);
var authenticationInfo = new AuthenticationInfo(
    config["Ez.Hress.Auth.Key"] ?? string.Empty,
    config["Ez.Hress.Auth.Issuer"] ?? string.Empty,
    config["Ez.Hress.Auth.Audience"] ?? string.Empty,
    config["Ez.Hress.Auth.Salt"] ?? string.Empty);
var sessionInfo = new SessionInfo(
    config["Ez.Hress.Auth.SessionKey"] ?? string.Empty,
    config["Ez.Hress.Auth.Issuer"] ?? string.Empty,
    TimeSpan.FromDays(int.TryParse(config["Ez.Hress.Auth.SessionDays"], out var sessionDays) ? sessionDays : 30));

var host = new HostBuilder()
    .ConfigureFunctionsWebApplication(builder =>
    {
        builder.UseMiddleware<CorsMiddleware>();
    })
    .ConfigureServices((context, services) =>
    {
        services.AddApplicationInsightsTelemetryWorkerService();
        services.ConfigureFunctionsApplicationInsights();

        services.AddSingleton(corsPolicy);
        services.AddSingleton(publicSite);
        services.AddSingleton(dbConnectionInfo);
        services.AddSingleton(blobConnectionInfo);
        services.AddSingleton(TimeProvider.System);

        // Authentication
        services.AddSingleton(authenticationInfo);
        services.AddSingleton(sessionInfo);
        services.AddSingleton<IAuthenticationDataAccess, AuthenticationSqlAccess>();
        services.AddSingleton<ITokenIssuer, JwtTokenIssuer>();
        services.AddSingleton<ITokenValidator, JwtTokenValidator>();
        services.AddSingleton<IPasswordAttemptsDataAccess, PasswordAttemptsTableAccess>();
        services.AddSingleton<PasswordAttemptsInteractor>();
        services.AddSingleton<IPasswordResetDataAccess, PasswordResetTableAccess>();
        services.AddSingleton<PasswordResetInteractor>();
        services.AddSingleton<ILoginStampDataAccess, LoginStampTableAccess>();
        services.AddSingleton<UserLoginInteractor>();
        services.AddSingleton<AuthenticationInteractor>();
        services.AddSingleton<SessionInteractor>();

        // Email. Local development only writes it to the log. Without the settings nothing is sent, but the rest of the API works.
        var emailConnectionString = config["Ez.Hress.Auth.Email.ConnectionString"];
        var emailFrom = config["Ez.Hress.Auth.Email.From"];
        if (context.HostingEnvironment.IsDevelopment())
            services.AddSingleton<IEmailSender, ConsoleEmailSender>();
        else if (string.IsNullOrWhiteSpace(emailConnectionString) || string.IsNullOrWhiteSpace(emailFrom))
            services.AddSingleton<IEmailSender, NoopEmailSender>();
        else
        {
            // Someone is waiting for the page to answer, so give up soon.
            var emailOptions = new EmailClientOptions();
            emailOptions.Retry.MaxRetries = 1;
            emailOptions.Retry.NetworkTimeout = TimeSpan.FromSeconds(10);
            services.AddSingleton<IEmailSender>(_ => new AcsEmailSender(new EmailClient(emailConnectionString, emailOptions), emailFrom));
        }

        // OAuth. The registry is read on first use, so a mistake in the setting stops OAuth but not the whole API.
        services.AddSingleton(_ => ClientSettings.ParseRegistry(config["Ez.Hress.Auth.Clients"]));
        services.AddSingleton<IAuthorizationCodeDataAccess, AuthorizationCodeTableAccess>();
        services.AddSingleton<OAuthInteractor>();
    })
    .Build();

host.Run();
