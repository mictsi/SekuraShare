# Production Configuration Guide

This guide focuses on secure production settings for SekuraShare.

## 1) Secrets and credentials

Set strong values before deployment:

- `AdminAuth:Username`: non-default admin name.
- `AdminAuth:PasswordHash`: required password hash. New hashes use Argon2id and fall back to scrypt if Argon2id is unavailable. Legacy PBKDF2-SHA256 hashes are still accepted.
- `Encryption:Passphrase`: long random secret (32+ chars recommended). The app refuses to start when it is missing or shorter than 15 characters.

Recommendations:

- All configuration lives in `.env` files (`Section__Key=value`). Only `.env.template` belongs in source control — never commit `.env.prod`/`.env.dev` once secrets are filled in.
- Generate `AdminAuth:PasswordHash` with `./scripts/new-admin-password-hash.ps1`.
- The app fails startup if `AdminAuth:PasswordHash` is missing or invalid.
- Prefer environment variables or secret stores.
- Rotate admin credentials independently. Changing `Encryption:Passphrase` without re-encrypting data invalidates existing encrypted records and outstanding access codes.

### Encryption at rest and upgrades

New share secrets, responses, TOTP secrets and SMTP passwords automatically use ML-KEM-1024 with AES-256-GCM. This includes an outer layer for browser-encrypted data. There is no enable switch. Use the same `Encryption__Passphrase` across replicas. For a new installation, generate at least 32 random bytes and encode them as Base64. Store that value separately from database backups and protect it as the sole recovery secret.

Back up the database and stop older writers before upgrading. Apply the SQL Server or PostgreSQL `ExpandEncryptedColumns` migration, either at startup or through your normal migration process. It widens both TOTP fields and the SMTP password field. SQLite already stores these as unbounded text. Upgrade all replicas together. Old binaries cannot read the new format, so rollback after new writes requires a compatible reader or restoration of the pre-upgrade backup.

The existing passphrase opens older AES-GCM records and the browser still handles existing extra-password payloads. Existing ciphertext stays unchanged on read. New encryption applies when a secret is created or replaced. See [Secret protection](../DESIGN.md#secret-protection) for the format and limitations.

## 2) Network and TLS

For production, enable HTTPS redirection and bind the listen URL:

```dotenv
Application__EnableHttpsRedirection=true
```

Bind the endpoint behind a reverse proxy or directly with TLS certs. Example HTTP-only (reverse proxy handles TLS):

```dotenv
ASPNETCORE_URLS=http://0.0.0.0:5099
```

Leave `ASPNETCORE_URLS` unset for containers (the image binds port 8080) and App Service (the deploy script sets it).

If the app is hosted under a sub-URI on the web server, configure `Application__PathBase`.

Examples:

- Root deployment: `Application__PathBase=/`
- Subpath deployment: `Application__PathBase=/sekurashare`

Configure `Application__TimeZoneId` if admin and recipient pages should display times in a specific timezone instead of `UTC`.

Examples:

- IANA: `Application__TimeZoneId=Europe/Stockholm`
- Windows: `Application__TimeZoneId=W. Europe Standard Time`

Authentication cookies remain session-only, so closing the browser ends the session. The default idle timeout is 60 minutes and can be configured with:

- `Application__AuthenticationSessionTimeoutMinutes`
- `Application__AuthenticationSlidingExpiration`

If exposing directly on internet, terminate TLS at app or trusted ingress and restrict inbound ports.

### Reverse proxy and forwarded headers

When the app runs behind a reverse proxy, enable forwarded-header processing so audit logs record the real client IP and IP-based checks (such as the local login fallback) see the actual caller instead of the proxy:

```dotenv
ForwardedHeaders__Enabled=true
ForwardedHeaders__KnownProxies__0=127.0.0.1
ForwardedHeaders__KnownNetworks__0=10.0.0.0/8
```

`X-Forwarded-For` and `X-Forwarded-Proto` are only accepted from the listed proxies/networks; startup fails when the section is enabled without any trusted source configured.

### Local login fallback with OIDC

When OIDC is enabled, `OidcAuth:LocalLoginFallback` controls whether the built-in username/password form stays reachable:

- `LoopbackOnly` (default): only requests from the app host itself can use the form (break-glass access).
- `Never`: every sign-in goes through OIDC.
- `Always`: the form stays available to everyone (not recommended).

### Passkeys (WebAuthn)

Local users can complete second-factor sign-in with a passkey instead of an authenticator code once the feature is configured:

```dotenv
Passkey__Enabled=true
Passkey__ServerDomain=sekurashare.example.com
Passkey__ServerName=SekuraShare
Passkey__Origins__0=https://sekurashare.example.com
```

- `ServerDomain` is the WebAuthn relying-party ID (the site's domain). Registered passkeys are bound to it — changing the domain invalidates every passkey.
- `Origins` lists the exact web origins users sign in from; startup fails when the section is enabled without them.
- Browsers only offer WebAuthn in a secure context, so the site must be served over HTTPS (localhost is exempt for development).
- Users register passkeys from their profile; administrators can remove a user's passkeys from the user editor (audit operations `local-user.passkey.register`, `local-user.passkey.login`, `local-user.passkey.remove`, `local-user.passkey.reset`).
- A user with both TOTP and passkeys gets a chooser during sign-in; either method completes the second factor.

### Login throttling

Local password checks, TOTP verification and enrollment, and pending passkey checks share an account limit in the configured database. An interrupted verification counts as an attempt. A full sign-in clears the count. The defaults allow five attempts with a 15-minute pause and a 60-minute failure window.

```dotenv
LoginThrottle__FailedAttemptLimit=5
LoginThrottle__PauseMinutes=15
LoginThrottle__FailureWindowMinutes=60
```

Apply the `SecurityState` migration on the selected backend before serving traffic if startup migrations are disabled. Upgrade all replicas together. Use a shared database and shared ASP.NET Core Data Protection keys across replicas. Pre-upgrade local cookies require a new login. Pending second-factor cookies expire after ten minutes. Local account changes invalidate outstanding cookies on their next request. The initiating browser receives a fresh cookie after a successful self-service password change.

Previously opened secure shares count as used. Unopened shares retain their existing encryption format and remain readable until consumed or expired. Information request codes remain reusable until expiration. Reload a request after a conflicting edit.

## 3) Storage backend selection

Set:

- `Storage__Backend`: `sqlite`, `sqlserver`, or `postgresql`

### SQLite

Use only for small/single-instance deployments. SQLite startup migrations should run with a single application instance; if a migration is interrupted, clear the EF Core `__EFMigrationsLock` table before retrying:

```dotenv
Storage__Backend=sqlite
SqliteStorage__ConnectionString=Data Source=/var/lib/sekurashare/sekurashare.db
SqliteStorage__ApplyMigrationsOnStartup=true
```

### SQL Server

Use encrypted transport and managed identity/least privilege where possible:

```dotenv
Storage__Backend=sqlserver
SqlServerStorage__ConnectionString=Server=tcp:sql.example.com,1433;Database=SekuraShare;Encrypt=True;TrustServerCertificate=False;User ID=...;Password=...
SqlServerStorage__ApplyMigrationsOnStartup=true
```

### PostgreSQL

Require SSL mode and least-privilege DB user:

```dotenv
Storage__Backend=postgresql
PostgresqlStorage__ConnectionString=Host=db.example.com;Port=5432;Database=sekurashare;Username=sekurashare_app;Password=...;SSL Mode=Require;Trust Server Certificate=false
PostgresqlStorage__ApplyMigrationsOnStartup=true
```

### Database resilience

The app retries transient errors for all three database providers. Configure the retry policy with the following settings.

- `DatabaseResilience__MaxAttempts`: total database attempts before failing startup checks or a request. Default `3`.
- `DatabaseResilience__DelayMilliseconds`: wait time between attempts. Default `1000`.

The `/health` endpoint performs a live database connectivity probe for `sqlite`, `sqlserver`, and `postgresql`.

## 4) Share lifetime and cleanup

Security-related retention:

- `Share__DefaultExpiryHours`: keep short (example `1`–`4`).
- `Share__CleanupIntervalSeconds`: low enough to clear expired items quickly (example `30`–`60`).

Example:

```dotenv
Share__DefaultExpiryHours=2
Share__CleanupIntervalSeconds=30
```

## 5) Mail notifications

Configure the `Mail` section if administrators and share creators should receive an email when a share is opened:

```dotenv
Mail__SmtpHost=smtp.example.com
Mail__Port=587
Mail__Username=sekurashare
Mail__Password=<secret>
Mail__UseTls=true
Mail__SenderEmail=sekurashare@example.com
Mail__SenderDisplayName=SekuraShare
Mail__AdminNotificationRecipients=admin1@example.com;admin2@example.com
Mail__NotifyAdminsOnShareAccess=true
Mail__NotifyCreatorOnShareAccess=true
Mail__ShareAccessedSubjectTemplate=Share used: {{SharedUsername}} for {{RecipientEmail}}
```

The multi-line `Mail__ShareAccessedBodyTemplate` cannot be represented in a `.env` file; the built-in default applies, and both templates are editable in the admin mail configuration UI.

The SMTP password is encrypted at rest with `Encryption:Passphrase` when stored in a database backend, and the admin mail form never echoes it back — leave the password field blank to keep the stored value. The app automatically encrypts recognizable legacy plaintext at startup. A legacy plaintext SMTP password that looks like a Base64 encrypted record can require manual recovery. If authentication fails, verify the passphrase and restore the credential from a trusted source before restarting.

Template placeholders:

- `{{ShareId}}`
- `{{CreatedBy}}`
- `{{RecipientEmail}}`
- `{{SharedUsername}}`
- `{{AccessedBy}}`
- `{{AccessedAt}}`
- `{{ExpiresAt}}`
- `{{TimeZoneId}}`

## 6) Operational hardening

- Set `AllowedHosts` to known hostnames instead of `*` when possible.
- Run app with least-privileged OS account.
- Restrict database account to only required schema/table permissions.
- Store logs centrally and monitor audit events (`admin.login`, `share.access`, `share.create`, `share.revoke`).
- Back up database securely (encrypted backups).

## 7) Example production configuration

Create `.env.prod` from the template (`cp .env.template .env.prod`) and adjust, for example:

```dotenv
ASPNETCORE_ENVIRONMENT=Production
Application__EnableHttpsRedirection=true
Application__TimeZoneId=UTC
ASPNETCORE_URLS=http://0.0.0.0:5099
Storage__Backend=postgresql
PostgresqlStorage__ConnectionString=Host=db.example.com;Port=5432;Database=sekurashare;Username=sekurashare_app;Password=...;SSL Mode=Require;Trust Server Certificate=false
PostgresqlStorage__ApplyMigrationsOnStartup=true
Share__DefaultExpiryHours=2
Share__CleanupIntervalSeconds=30
```

The file is read by docker compose (`env_file`), the start scripts, and `scripts/deploy-appservice.ps1`. Keep secrets out of source control; inject the most sensitive values through the environment or a secret store when possible.
