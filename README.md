# Hress.Auth

Authentication service for Hress.Org and other Hress apps: hosted login, OAuth 2.0 authorization code + PKCE, and token issuing. Moved out of [`kromby/Hress.Org`](https://github.com/kromby/Hress.Org) (see kromby/Hress.Org#780).

> Status: password login, the legacy magic-code exchange (kromby/Hress.Org#783), the OAuth flow (kromby/Hress.Org#791) and the hosted pages (kromby/Hress.Org#790) are in. Hress.Org switches over in kromby/Hress.Org#786 and kromby/Hress.Org#787.

## API

| Endpoint | Caller | What it does |
|---|---|---|
| `GET /api/health` | anyone | Liveness |
| `GET /api/authorize` | apps, by sending the browser there | OAuth 2.0 authorization endpoint, see below |
| `POST /api/token` | apps | OAuth 2.0 token endpoint, see below |
| `POST /api/login` `{ username, password }` (JSON) | the auth app's own login page only (same origin) | Checks the password and sets the `__Host-hress-session` cookie (HttpOnly, Secure, SameSite=Lax). Returns 204, **no token**. 401 on wrong credentials, 429 after too many, 403 cross-site, 415 if not JSON |
| `POST /api/authenticate` `{ code }` | Hress.Org SPA `/login/magic` (**legacy**) | Exchanges a one-use magic code from the old site for an access token. Not for new apps |
| `POST /api/authenticate/magic` | Hress.Org SPA, `?legacy=true` links (**legacy**) | With `X-Custom-Authorization: token <access token>`: returns a magic code, valid for 60 seconds, that logs the user in on the old site. The old site does not mark codes as used, so there the code works until it expires. 401 without a valid token |
| `PUT /api/password` `{ password, newPassword }` (JSON) | the auth app's own change-password page only (same origin) | Changes the logged-in user's password (session cookie), ends all the user's logins and gives this browser a new session. Returns 202. 400 if the new password is shorter than 8 characters, 401 with `{ "error": "wrong_password" }` on a wrong current password, 401 with no body when not logged in, 429 after too many wrong passwords, 403 cross-site |
| `POST /api/password/forgot` `{ user, client_id }` (JSON) | the auth app's own forgot-password page only (same origin) | Sends a password link by email, see below. 202 whether or not the user exists, 429 after too many requests, 403 cross-site |
| `POST /api/password/reset` `{ code, newPassword }` (JSON) | the auth app's own reset page only (same origin) | Sets a new password with the code from the link and ends all the user's logins. 204, no login. 400 with `{ "error": "invalid_code" }` when the link doesn't work, 400 with no body if the password is shorter than 8 characters, 403 cross-site |
| `POST /api/logout/all` | the auth app's own `/logout-all` page only (same origin) | Ends all the user's logins, see below. 204, 401 without a session, 403 cross-site |
| `POST /api/introspect` `token=…` (form) | APIs of apps, server to server | `{ "active": true }` if the access token is valid and its login hasn't been ended, otherwise `false` (RFC 7662, without caller authentication and with no other fields). An error means the check couldn't be made |

Access tokens: HS256 JWT, `sub` = user id, 7 days, same format Hress.Org issued.

### Ending logins

Each user can have a **login stamp**: a random value in the `LoginStamps` table (created on first use), one row per user. Sessions, authorization codes and access tokens carry the stamp from the login they came from, and work only while it is still the user's stamp. A new stamp ends all of them at once. There are no times to compare, so clocks don't matter and logging in again works right away.

- `/logout-all`, changing the password and setting a forgotten one save a new stamp. Normal log out only ends the session in that browser.
- Password changes save it before and after the password. The first one makes sure that logins can be ended before anything changes. The second catches a login with the old password from in between.
- Unused magic codes (hand-over to and from the old site) carry no stamp, so they are cancelled at the same time.
- A user without a row, and logins from before this existed, have no stamp and match each other.
- Locked and deleted users (`adm_User.IsLocked`, `Deleted`) can't log in, and logins they already have stop working.
- **Apps must ask.** An access token is still correctly signed after its login has ended. An app's API has to call `/api/introspect`, and may cache the answer for a short time. Hress.Org caches it for a minute.
- If Table Storage or the database is down, the auth service refuses to continue. An app decides for itself what to do when it gets no answer.
- Not covered: the old site's own login, **which can also give a new login to Hress.Org** through a magic code (its link to Harðhausar), and push notifications an app has already set up on a device.

#### Block a user or end their logins by hand

There is no admin page. Find the user's ID first, and replace `123` with it below.

```sql
SELECT Id, Username, IsLocked, Deleted, LastLoggedIn FROM adm_User WHERE Username = 'username'
```

**Block:** the user can't log in, and the logins they have are refused. Works right away here, and within about a minute on Hress.Org.

```sql
UPDATE adm_User SET IsLocked = 1 WHERE Id = 123
```

**End all logins** without blocking, for example after a lost phone. Give the user a new stamp, then cancel their unused magic codes:

```bash
az storage entity insert --account-name ezsthressauth --table-name LoginStamps --if-exists replace \
  --entity PartitionKey=123 RowKey=stamp Stamp="manual-$(openssl rand -hex 16)"
```

```sql
UPDATE adm_MagicCode SET DeletedBy = InsertedBy WHERE InsertedBy = 123 AND Deleted > GETDATE() AND DeletedBy IS NULL
```

**Unblock:** end all logins as above first, or logins from before the block that haven't expired can work again. Then:

```sql
UPDATE adm_User SET IsLocked = 0 WHERE Id = 123
```

- A new stamp must never be one the user has had before, and don't delete the row: that makes logins from before the first stamp work again.
- One login can't be ended by itself, only all of them.
- The old site doesn't check `IsLocked`, so a blocked user can still use it, but can't get from there to Hress.Org.

### Limit on password guesses

`POST /api/login` and `PUT /api/password` allow 5 attempts. After that each attempt starts a wait: 30 seconds, then double each time up to 15 minutes. During the wait the answer is 429 with `Retry-After`, even for the correct password. A correct password or a day without attempts starts the count over.

- Each attempt is counted before the password is checked, so parallel guesses don't get around the limit.
- Login attempts are counted by username, ignoring case, spaces at the end and variants such as full-width letters. This happens before the user is looked up, so existing and unknown usernames get the same answers. A spelling that differs in any other way is refused, even if SQL Server would accept it.
- The two endpoints have separate counts.
- The count is in the `PasswordAttempts` table (created on first use), under a keyed hash. The text typed is never stored.
- **If Table Storage is unavailable, no password is checked** and login fails. Without the count, guessing would be unlimited, and the OAuth flow needs the same storage anyway.
- Not covered: trying one password on many usernames. A limit per IP address needs a header that callers can't set, and that hasn't been confirmed on Static Web Apps.
- Someone who keeps guessing can keep a user from logging in while it lasts, but not end sessions that are already active.

### Forgotten password

The user types a username or email address on `/forgot` and gets a link to `/reset` by email. Email addresses come from `upf_Communication` (type 82), where the old site keeps them. Several users with the same address each get their own email.

- The link works once, for 30 minutes. A newer link, or changing the password, cancels it. Only a SHA-256 hash of the code is stored, one row per user in the `PasswordResets` table (created on first use).
- The code comes after `#` in the address, so it doesn't reach server logs. Opening the link doesn't use it up, because mail scanners do that. The address is built from `Ez.Hress.Auth.PublicOrigin`, never from the request.
- The answer doesn't show whether the user exists: it is the same text, takes at least 3 seconds, and a failure to send is only logged.
- Requests are limited like password guesses, by the text typed and by user. The limit per user is only logged.
- Locked and deleted users (`adm_User.IsLocked`, `Deleted`) get no link.
- Setting a new password starts the count of wrong passwords over, and sends an email saying the password was changed. It also ends all the user's logins.
- Only `ApiPassword` changes, not the old site's own password.

Email goes through Azure Communication Services (`IEmailSender`). In local development it is written to the log instead. Without the email settings `/forgot` answers with an error, and everything else works. There is no limit of our own on the total number of emails: Azure allows 100 an hour.

### OAuth 2.0 authorization code + PKCE

1. The app sends the browser to `/api/authorize` with `response_type=code`, `client_id`, `redirect_uri`, `state`, `code_challenge` and `code_challenge_method=S256`.
   - Unknown `client_id` or unregistered `redirect_uri`: a 400 page, never a redirect.
   - Another mistake: back to `redirect_uri` with `error` and `state`.
   - Not logged in: on to `/login` with the same query. After login, the page sends the browser back to `/api/authorize` with it.
   - Logged in: back to `redirect_uri` with `code` and `state`.
2. The app checks `state`, then posts `grant_type=authorization_code`, `code`, `redirect_uri`, `client_id` and `code_verifier` to `/api/token` as `application/x-www-form-urlencoded`. It gets `{ access_token, token_type, expires_in }`, or 400 with `{ error }`.

Codes last 60 seconds and work once. A failed attempt uses the code up too. Only their SHA-256 hash is stored, in the `AuthorizationCodes` table (created on first use). There are no client secrets and no refresh tokens.

`Ez.Hress.Auth.Clients` is a JSON array of apps. Redirect URIs are compared exactly, and must be https (or http on localhost):

```json
[{
  "client_id": "hress-org",
  "name": "Hress.org",
  "redirect_uris": ["https://www.hress.org/login/callback"],
  "post_logout_redirect_uris": ["https://www.hress.org/"],
  "return_uris": ["https://www.hress.org/profile"]
}]
```

An app's origin must also be in `Ez.Hress.Auth.AllowedOrigins`, or its browser code can't call `/api/token`.

### Pages

| Page | Query | What it does |
|---|---|---|
| `/login` | the `/api/authorize` query, which sends people here | Login form, then back to `/api/authorize` |
| `/password` | `client_id`, `return_uri` (optional) | Change password. Asks for login first when needed. Links back to the app |
| `/forgot` | the query from `/login` (optional) | Sends a password link by email. Links back to `/login` with the same query |
| `/reset` | `client_id`, `return_uri` (optional), code after `#` | Sets a new password, then links to the app |
| `/logout` | `client_id`, `post_logout_redirect_uri` (optional) | Ends the session in this browser, then goes back to the app. Tokens the app already has stay valid until they expire |
| `/logout-all` | `client_id`, `return_uri` (optional) | Button that ends all the user's logins. Asks for login first when needed. Links back to the app |

`/logout` works without asking, so an app's log-out link takes one click. The trade-off: a link on another site can log someone out too. That is a nuisance, but exposes nothing.

The pages use `GET /api/session` (204 or 401, 403 cross-site), `POST /api/logout` (403 cross-site), and `GET /api/return`, which only sends people to addresses the app has registered. **Pages never follow an address from their own query, and show nothing from it.**

## Layout

```
api/
├── Ez.Hress.Auth/                # Domain: Entities/, UseCases/, DataAccess/, Services/ (see ARCHITECTURE_RULES.md)
├── Ez.Hress.Auth.FunctionsApi/   # Azure Functions (.NET 10 isolated), served as the SWA managed API under /api
└── Ez.Hress.Auth.UnitTest/       # xUnit + Moq
web/                              # Hosted pages (login, change password, log out) + staticwebapp.config.json
```

## Hosting

One Azure Static Web App (Free plan) serves the pages and the managed Functions API on the same origin, so the login session cookie and the pages share one address. Other apps call the API from the browser (e.g. `POST /api/token`). CORS for that is handled in code by `CorsMiddleware`, because the SWA managed API has no CORS setting. Any HTTP trigger called from another site must accept `options`.

| Resource | Name |
|---|---|
| Static Web App | `ez-stapp-hressauth` (ez-rg-hressorg, West Europe) |
| Storage (OAuth codes, password attempts, password links and login stamps, Table Storage) | `ezsthressauth` |
| Email | `ez-acs-hressauth`, `ez-ecs-hressauth` (Azure Communication Services) |
| Application Insights | `ez-appi-hressauth` |

Same SQL database as Hress.Org (`adm_User`, `adm_MagicCode`, `upf_Communication`).

## Settings

App settings on the Static Web App (Environment variables). Local: copy `api/Ez.Hress.Auth.FunctionsApi/local.settings.example.json` to `local.settings.json` (git-ignored).

| Setting | Purpose |
|---|---|
| `Ez.Hress.Auth.AllowedOrigins` | Comma-separated origins allowed to call the API from a browser, matched exactly |
| `Ez.Hress.Auth.PublicOrigin` | The auth app's own address (e.g. `https://auth.example`). `POST /api/login` compares `Origin` with it when a browser doesn't send `Sec-Fetch-Site`. Links in emails start with it. Update it when adding a custom domain |
| `Ez.Hress.Auth.Storage.ConnectionString` | Table Storage for OAuth authorization codes, the password attempt count, password links and login stamps |
| `Ez.Hress.Database.ConnectionString` | Hress SQL database |
| `APPLICATIONINSIGHTS_CONNECTION_STRING` | Telemetry |
| `Ez.Hress.Auth.{Key,Issuer,Audience}` | Token signing (#783). The key must be at least 32 bytes. New key, so tokens from Hress.Org stop working at switch-over |
| `Ez.Hress.Auth.Salt` | Password hashing salt. **Must equal Hress.Org's current salt**, or existing passwords stop matching |
| `Ez.Hress.Auth.SessionKey` | Signs the auth app's own login session cookie (`__Host-hress-session`), and the key for the password attempt count is derived from it. Separate from the token key |
| `Ez.Hress.Auth.SessionDays` | Session lifetime in days (default 30) |
| `Ez.Hress.Auth.Email.ConnectionString` | Azure Communication Services, for password links |
| `Ez.Hress.Auth.Email.From` | Sender address, from a domain connected to that service |
| `Ez.Hress.Auth.Clients` | OAuth client registry, a JSON array (see above) |

Secrets never go in the repo.

## Build and run

```bash
cd api
dotnet build Ez.Hress.Auth.sln
dotnet test Ez.Hress.Auth.sln
cd Ez.Hress.Auth.FunctionsApi && func start --port 7073
curl -i http://localhost:7073/api/health -H "Origin: http://localhost:3000"
```

To run pages and API together like production: `swa start web --api-location api/Ez.Hress.Auth.FunctionsApi`.

## CI/CD

`.github/workflows/ci-cd.yml` builds and tests on every push and PR. Pushes to `main` deploy to the Static Web App, using the `AZURE_STATIC_WEB_APPS_API_TOKEN` repo secret.
