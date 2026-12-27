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
- The app validates `AdminAuth:PasswordHash` at startup. The configured credentials bootstrap an empty local user directory. Once users exist, manage passwords, names and access in the database through the application. Keep a working administrator during changes.
- The configured username and hash initialize an empty local directory. Afterwards use **Users** or **My profile** to manage the account. Configuration changes cannot reset its password or recreate a deleted or renamed account in a populated directory. Keep an independent enabled administrator for recovery.
- Prefer environment variables or secret stores.
- Rotate admin credentials independently. Changing `Encryption:Passphrase` without re-encrypting data invalidates existing encrypted records and outstanding access codes.

### Encryption at rest and upgrades

New share secrets, responses, TOTP secrets and SMTP passwords automatically use ML-KEM-1024 with AES-256-GCM. This includes an outer layer for browser-encrypted data. There is no enable switch. Use the same `Encryption__Passphrase` across replicas. For a new installation, generate at least 32 random bytes and encode them as Base64. Store that value separately from database backups and protect it as the sole recovery secret.

Back up the database and stop older writers before upgrading. Apply the SQL Server or PostgreSQL `ExpandEncryptedColumns` migration, either at startup or through your normal migration process. It widens both TOTP fields and the SMTP password field. SQLite already stores these as unbounded text. Upgrade all replicas together. Old binaries cannot read the new format. Roll back with a compatible reader or follow the isolated restore procedure below.

The existing passphrase opens older AES-GCM records and the browser still handles existing extra-password payloads. Existing ciphertext stays unchanged on read. New encryption applies when a secret is created or replaced. See [Secret protection](../DESIGN.md#secret-protection) for the format and limitations.

### Restore an older backup without reopening links

An older copy may contain a secret already released or revoked, an earlier response or a since-deleted user. Treat any backup rollback as a recovery event.

1. Block public traffic and stop all writers. Restore to a new isolated target. Keep the original backup intact. Disable outbound mail and use a **fresh** Data Protection directory for the recovered service to reject old cookies.
2. Select the passphrase version corresponding to that backup from a separate secret store. Verify the destination independently. Bring the isolated schema up to date using the normal migrations before running maintenance. Keep the web host stopped for the command.
3. Unless you can reconcile every later release, revocation, deletion and edit from an independent authoritative source, **delete all restored shares, requests and responses**. In the published directory with only the isolated target configured, run `dotnet SekuraShare.dll maintenance invalidate-restored-links confirm-delete-all-links`. This intentionally destroys even unused links. The deletions and the `maintenance.invalidate-restored-links` audit event commit together. Arrange replacement links through verified contacts.
4. Require a zero exit status. Verify both record sets are empty and both a previously consumed link and a revoked link are unavailable. Reconcile accounts, roles, password resets, passkeys, TOTP changes, recipient approvals and retention since the snapshot. Confirm login and `/health` in isolation before restoring network access. For an uncertain commit or any failure, keep traffic blocked and inspect the database before retrying.

Rehearse with synthetic data before each release. Back up two unexpired shares and a request, consume one share and revoke the other, restore the earlier copy, then repeat the checks above. The `StorageMaintenanceTests` suite exercises this sequence with SQLite.

### Rotate the database passphrase

1. Rehearse on an isolated copy. Under the current passphrase verify a legacy record, a newly issued code, a current TOTP sign-in and SMTP delivery to a test sink. Resolve any unreadable credentials first. Keep recovery secrets versioned separately from their corresponding encrypted backups.
2. Pause creation. Let outstanding shares and requests complete or expire, or revoke them with the owners' approval. Wait for cleanup. The rotation command refuses remaining requests and any shares with outstanding payloads or codes. Existing code hashes cannot be converted without the codes.
3. Stop all replicas and back up the drained database. Inject the current `Encryption__Passphrase` and a distinct random `Encryption__NewPassphrase` into the offline process from the secret store. Keep both out of command lines, logs, deployment settings and the backup.
4. Run `dotnet SekuraShare.dll maintenance rotate-passphrase confirm-offline` from the published directory. It reads legacy and current envelopes, re-encrypts and verifies confirmed and pending TOTP secrets and the stored SMTP password, and commits them with a `maintenance.rotate-passphrase` audit event in one transaction. If the result is uncertain, keep writers stopped. Inspect the event and test the matching secret on an isolated copy before proceeding.
5. On success, remove the temporary variable and configure **all** replicas with the new passphrase before starting them. Recheck TOTP, SMTP, a new share and a new response in isolation. Keep the old secret available only for retained backups. Any rollback must follow the restore procedure above.

### Session keys and replicas

Docker Compose mounts `sekurashare-keys` at `/app/keys`. The App Service helper uses `/home/data/sekurashare/keys`. On other hosts set `DataProtection__KeyRingPath` to an absolute, private, persistent directory outside the web root and deployment tree. Without that setting the framework chooses the key store. Switching stores can require a new login.

Mount the same directory on every replica of **one** deployment. A local Docker volume is host-specific. For multiple hosts use a shared mount and a shared server database. Keep each environment and staging slot separate. Restrict key access to the application identity and encrypt the underlying storage. Explicit file persistence does not itself encrypt the key files. Back up the key ring separately and test a login across a restart and between replicas. See [Microsoft's Data Protection guidance](https://learn.microsoft.com/en-us/aspnet/core/security/data-protection/configuration/overview?view=aspnetcore-10.0).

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

When the app runs behind a reverse proxy, enable forwarded-header processing so IP-based checks such as the local login fallback see the caller:

```dotenv
ForwardedHeaders__Enabled=true
ForwardedHeaders__KnownProxies__0=127.0.0.1
ForwardedHeaders__KnownNetworks__0=10.0.0.0/8
```

`X-Forwarded-For` and `X-Forwarded-Proto` are only accepted from the listed proxies/networks; startup fails when the section is enabled without any trusted source configured.

### Entra recipient access

Use the tenant-specific HTTPS issuer from the ID token for `OidcAuth__Authority`. Configure each approved address once, with its unique user object ID from that tenant. For a guest, use the guest object in the issuing tenant. Confirm the account belongs to the intended person through a trusted channel. Increment the array index for each additional mapping.

```dotenv
OidcAuth__Authority=https://login.microsoftonline.com/<tenant-guid>/v2.0
OidcAuth__Recipients__0__Email=partner@example.com
OidcAuth__Recipients__0__ObjectId=<object-guid>
```

Restart all replicas with the same configuration. Approval requires a validated issuer, an ID token subject and an object ID bound to the link. The recipient still supplies the access code. Removing a mapping immediately blocks the corresponding recipient after restart. A replacement account at the same address needs a new link. See [Microsoft's ID token claims reference](https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference).

New links use the local user ID or the validated issuer and subject for ownership. Creator notifications use the active local owner's current directory address. In **Users**, save the address, verify it independently with the owner, then select the verification checkbox and save again. Existing addresses start unconfirmed. Changes to the address or disabling the account clear confirmation. Unresolved and external owners receive no automatic creator mail. Changing the OIDC client or issuer can change external ownership keys.

After upgrading, review unresolved links under **Users → Review legacy access**. Verify the record, creation time, previous label and account ID independently before granting access. Assignments are permanent and audited as `legacy.assign-owner` or `legacy.assign-recipient`. Only enabled local sharing accounts can be selected as legacy owners. Leave unclear cases under administrator control, or revoke and reissue the link. The previous email or username alone never grants access.

### Local login fallback with OIDC

When OIDC is enabled, `OidcAuth:LocalLoginFallback` controls whether the built-in username/password form stays reachable:

- `LoopbackOnly` (default): only requests from the app host itself can use the form (break-glass access).
- `Never`: every sign-in goes through OIDC.
- `Always`: the form stays available to everyone (not recommended).

For Entra-required links set `OidcAuth__Authority` to the exact HTTPS issuer for one tenant. For each approved recipient set both `OidcAuth__Recipients__0__Email` and `OidcAuth__Recipients__0__ObjectId`, incrementing the index for subsequent accounts. Confirm addresses and object IDs independently with the tenant administrator. Addresses and IDs must each be unique. Check the recipient binding after any directory change.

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
- Removing a passkey invalidates pending and active sessions. A user who must use a second factor needs another passkey or a confirmed authenticator before removing the last key. After an administrator resets all keys, required enrollment still applies.
- Pending sessions authorize only enrollment and verification for ten minutes. Unconfirmed authenticator keys expire after ten minutes and are cleared on password changes and resets.

### Login throttling

Local password checks, TOTP verification and enrollment, and pending passkey checks share an account limit in the configured database. An interrupted verification counts as an attempt. A full sign-in clears the count. The defaults allow five attempts with a 15-minute pause and a 60-minute failure window.

```dotenv
LoginThrottle__FailedAttemptLimit=5
LoginThrottle__PauseMinutes=15
LoginThrottle__FailureWindowMinutes=60
```

Apply migrations through `ReviewState` on the selected backend before serving traffic if startup migrations are disabled. Upgrade all replicas together. Use a shared database and shared ASP.NET Core Data Protection keys across replicas. Pre-upgrade local cookies require a new login. Pending second-factor cookies expire after ten minutes. Local account changes invalidate outstanding cookies on their next request. The initiating browser receives a fresh cookie after a successful self-service password change.

Use **Users → Review legacy access** to review unresolved pre-upgrade identities. Verify each assignment against independent evidence. Matching a historical name or email alone is insufficient. Leave ambiguous assignments unresolved and revoke or reissue the affected links if needed.

Previously opened secure shares count as used. Unopened shares retain their existing encryption format and remain readable until consumed or expired. Information request codes remain reusable until expiration. Reload a request after a conflicting edit.

## 3) Storage backend selection

Set:

- `Storage__Backend`: `sqlite`, `sqlserver`, or `postgresql`

### Azure App Service

Use external SQL Server or PostgreSQL with `scripts/deploy-appservice.ps1`. The [App Service home directory](https://learn.microsoft.com/en-us/azure/app-service/operating-system-functionality) is persistent network storage, which carries [SQLite locking and durability risks](https://www.sqlite.org/useovernet.html). The script rejects SQLite in both proposed settings and existing application settings. For older installations stop writes, take a consistent database backup, migrate and verify row counts and synthetic reads in isolation, then switch the existing storage settings separately. Keep the backup outside the deployed application.

The helper builds and validates the ZIP before Azure changes and explicitly disables target cleaning. Use a maintenance window, preserve known-good settings and a compatible package, and withhold traffic until `/health` succeeds. Deployment and settings changes are separate operations. If a later step fails, inspect the applied settings and migration state before rollback. Never expose settings or package contents in logs.

### SQLite

Use a local persistent volume and one application instance. Startup migrations enable write-ahead logging. Use an online SQLite backup or stop all writers before taking a consistent file snapshot. Investigate an interrupted migration and exclude live writers before handling a stale migration lock.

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

Transient read, readiness and startup errors may retry. The runner does not replay general writes. After a lost release acknowledgment the server checks the consumption ID to establish which caller succeeded. If delivery remains uncertain, ask the sender for a new share.

- `DatabaseResilience__MaxAttempts`: total database attempts before failing startup checks or a request. Default `3`.
- `DatabaseResilience__DelayMilliseconds`: wait time between attempts. Default `1000`.

Both startup and `/health` check connectivity, migration history and the presence of mapped tables and columns. Missing, newer or incomplete schemas block startup. Configure ingress readiness on `/health` and remove unhealthy replicas from service. The probe does not test write permissions, credentials for external services or integrity of stored data.

After a Release build, run `bash scripts/test-provider-upgrades.sh` with Docker to verify populated upgrades against disposable SQL Server Developer and PostgreSQL instances. Run `pwsh -NoProfile -File scripts/test-appservice-deployment.ps1` for an offline simulation of the deployment guards. Build an image with `docker build -t sekurashare:ci .` and run `bash scripts/test-container-startup.sh` to check replacement against existing volumes.

## 4) Share lifetime and cleanup

Access ends at expiry for recipients, owners and administrators. An owner can extend only an active request. Cleanup removes expired rows on subsequent passes. Large backlogs may take multiple passes.

- `Share__DefaultExpiryHours` supports 1–168 whole hours. Keep the default short.
- `Share__CleanupIntervalSeconds`: low enough to clear expired items quickly (example `30`–`60`).

Example:

```dotenv
Share__DefaultExpiryHours=2
Share__CleanupIntervalSeconds=30
```

## 5) Mail notifications

Configure the `Mail` section for separate notices to administrators and eligible local creators when the server releases a share. A release does not establish that the recipient viewed or saved it. Notices are best effort and queued in memory. Confirm addresses independently, review saved templates during upgrade and test delivery with synthetic data.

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
Mail__ShareAccessedSubjectTemplate=One-time share released
```

The multi-line `Mail__ShareAccessedBodyTemplate` cannot be represented in a `.env` file; the built-in default applies, and both templates are editable in the admin mail configuration UI.

The SMTP password is encrypted at rest with `Encryption:Passphrase` when stored in a database backend, and the admin mail form never echoes it back — leave the password field blank to keep the stored value. The app automatically encrypts recognizable legacy plaintext at startup. A legacy plaintext SMTP password that looks like a Base64 encrypted record can require manual recovery. If authentication fails, verify the passphrase and restore the credential from a trusted source before restarting.

Templates can use the following placeholders. Creator, recipient, username and accessor placeholders render as `[private]`.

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
- Back up the database securely. Keep its recovery passphrase and session keys separate.

### Logging and retention

- Use `Privacy__AuditRetentionDays` (default 90, range 1–3650) to retain identifiable security history for investigating access, account changes and failures. Cleanup deletes up to 1,000 expired audit rows and up to 1,000 legacy detailed metrics per pass. It also clears residual recipient metadata from previously consumed shares. Aggregate counters remain. Monitor backlog and cleanup failures.
- New application audit events omit IPs and user agents. Historical entries may include them until purged. For proxy and telemetry logs, omit full paths, queries, return URLs, headers and bodies. Use operation names and status codes. Verify synthetic markers from both link types, OIDC failures and search filters are absent in stdout, ingress logs, telemetry and exported audit details.
- If token troubleshooting was ever enabled, restrict access to historical logs, exports and backups. Investigate exposure through the incident process, invalidate affected sessions and tokens, and remove sensitive copies under the approved retention policy. The UI hiding historical OIDC details cannot recall previous exports.
- Choose and enforce external storage lifetimes separately. A starting policy is seven days for proxy diagnostics and temporary audit exports, 30 days for encrypted recovery backups and notification mail. Limit access to authorized operators, apply automatic expiry outside the application and verify deletion. Adjust these example periods to the deployment's approved requirements and tell users what applies.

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
