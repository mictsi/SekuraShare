# SekuraShare Design

This document describes the current design of the SekuraShare application. It focuses on the runtime architecture, data boundaries, core request flows, and the security decisions that shape the implementation.

## Purpose

SekuraShare is an ASP.NET Core MVC application for sharing temporary secrets without putting the secret directly in email, chat, or tickets. A signed-in sender creates a share for a recipient. The recipient opens a unique link and proves access with their email address plus a separate one-time access code. Shares expire automatically and can also be revoked or deleted after retrieval. The application also supports information requests, where a signed-in app user asks an external user to submit or update temporary information through a secure request link.

For higher-sensitivity shares, the sender can enable browser-side encryption with an extra password. In that mode, the browser encrypts the secret before form submission, the server adds an outer encryption layer to the opaque client payload, and the recipient must know the extra password to decrypt the secret in their browser.

## Technology Stack

- ASP.NET Core MVC on .NET 10 LTS.
- Razor views with Bootstrap, jQuery validation, and small project-specific JavaScript.
- Cookie authentication for application sessions.
- Optional OpenID Connect login, intended for Microsoft Entra ID or compatible providers.
- EF Core for SQLite, SQL Server, and PostgreSQL storage.
- Background hosted service for expired share and information request cleanup.

## Repository Layout

- `SekuraShare/` contains the web application.
- `SekuraShare/Controllers/` contains MVC request handlers.
- `SekuraShare/Views/` contains Razor UI.
- `SekuraShare/Services/` contains storage, crypto, audit, notification, authentication support, metrics, and background services.
- `SekuraShare/Data/` contains EF Core context setup, migrations, and storage registration.
- `SekuraShare/Models/` contains persisted domain models.
- `SekuraShare/ViewModels/` contains form and page models.
- `SekuraShare/wwwroot/` contains static assets and client-side encryption logic.
- `SekuraShare.Tests/` contains unit and integration tests.
- `scripts/` contains local helper, App Service deployment, and Docker asset generation scripts.
- `docs/` contains user-facing overview, flow, changelog, and release notes.

## Runtime Architecture

`Program.cs` is the composition root. It validates critical options, registers storage based on configuration, configures authentication and authorization policies, runs storage startup checks or migrations, initializes platform data, and wires the MVC routes.

The authenticated start page is `/Dashboard`, which links to the two operational consoles: `Secure shares` and `Information requests`. `/InformationRequests` is the admin console for request-information workflows, not a user workspace.

The main service boundaries are:

- `IShareStore`: creates, loads, updates, and deletes secure shares.
- `IInformationRequestStore`: creates, loads, updates, and deletes information requests and submitted user responses.
- `IAuditLogSink` and `IAuditLogReader`: persist and read audit events.
- `IPasswordCryptoService`: protects secrets at rest, including browser ciphertext, TOTP secrets and SMTP credentials.
- `IAccessCodeService`: generates and verifies access codes.
- `ILocalUserService`: manages local database-backed users and their password/TOTP state.
- `ISystemConfigurationService`: reads and updates runtime settings stored in the database.
- `IUsageMetricsService`: records dashboard metrics and event counters.
- `INotificationEmailService`: sends share-access notifications when configured.
- `IApplicationTime`: centralizes UTC time and display timezone behavior.

Controllers depend on these interfaces instead of concrete storage implementations. Storage-specific behavior is selected once during application startup by `AddConfiguredStorageBackend`.

## Storage Design

The app supports three storage backends through `Storage:Backend`:

- `sqlite`
- `sqlserver`
- `postgresql`

All three providers use EF Core and share the same logical schema:

- `SecureShares`
- `AuditLogs`
- `LocalUsers`
- `SystemConfigurations`
- `UsageMetricCounters`
- `UsageMetricEvents`
- `InformationRequests`

Each database provider has its own migration set under `SekuraShare/Data/Migrations/`. Startup optionally applies migrations and always checks connectivity, migration history and mapped columns. SQLite migration startup is treated carefully because EF Core uses a `__EFMigrationsLock` table for concurrency protection; interrupted SQLite migrations can leave a lock that must be cleared before another migration attempt.

Database-backed operations flow through `IDatabaseOperationRunner`, which centralizes retry behavior and maps provider failures into `DatabaseOperationException` for user-facing error handling and diagnostics.

## Data Model

`SecureShare` is the central business entity for one-time secret delivery. It contains:

- recipient email
- optional username or account name
- encrypted secret payload
- server-managed or client-encrypted secret mode
- optional instructions
- hashed access code
- random access token for the share URL
- creation and expiration timestamps
- creator display label and immutable owner key
- optional Entra recipient binding
- failed-attempt pause state

`InformationRequest` is the central business entity for collecting temporary user-provided information. It contains:

- user email
- request instructions
- encrypted user response payload
- server-managed or client-encrypted response mode
- hashed access code
- random access token for the request URL
- creation, expiration, and last-submitted timestamps
- creator display label and immutable owner key
- optional Entra recipient binding
- failed-attempt pause state

Access tokens are random hex strings and are unique in database-backed storage. Access codes are generated separately and stored only as hashes.

New audit logs capture operation, actor, success flag, optional target, correlation ID and approved reason codes. External recipients use a generic actor label. Usage metrics update aggregate counters only. Audit and notification failures are best effort except for legacy identity assignments, which must commit with their audit event.

All persisted `DateTime` values in EF Core are normalized to UTC through model converters.

## Main User Flows

### Create Share

1. A local or OIDC-authenticated user opens `Secure shares`.
2. The sender creates a share with recipient email, optional username, secret, instructions, expiry, and optional OIDC/client-encryption controls.
3. The app generates a share token and access code.
4. For server-managed shares, `PasswordCryptoService` encrypts the secret before persistence.
5. For client-encrypted shares, the browser submits only the encrypted payload. Raw editors have no form name.
6. `IShareStore` persists the share.
7. Audit and metric events are recorded.
8. The created page shows the share link and access code so they can be delivered over separate channels.

### Access Share

1. The recipient opens `/s/{token}`.
2. The app validates the token format and loads the share.
3. If the share requires OIDC, the app checks the validated issuer, approved object ID, invitation binding and current address mapping.
4. Otherwise, the recipient submits their email and access code.
5. Before release the app requires a browser readiness check and verifies expiry, per-share pause state, recipient identity, access code format and access code hash.
6. Failed attempts increment the share's failure counter and can pause further attempts for that specific share.
7. The server decrypts the storage layer, then conditionally marks an unused, unexpired and unpaused share as accessed and clears ciphertext, code hash, recipient identity, username and instructions in one database update. A unique consumption ID identifies the winner after a lost commit acknowledgment.
8. Only the winning request records successful access, queues optional notifications and returns the payload. The browser may still need the extra password. Loss of the response requires a new share.
9. The retrieving browser receives a ten-minute, HTTP-only, protected receipt matching that share and consumption ID. Deletion requires the receipt and an antiforgery token. Information requests use a separate response version for concurrent edits and support repeated submissions until expiry.

### Create Information Request

1. A local or OIDC-authenticated user opens `Information requests`.
2. The requester creates a request with user email, instructions, expiry, and optional OIDC/client-encryption controls.
3. The app generates a request token and a 15-character access code.
4. `IInformationRequestStore` persists the request without a user response.
5. Audit and metric events are recorded.
6. The created page shows the request link and access code so they can be delivered over separate channels.

### Submit Or Update Information Request

1. The user opens `/r/{token}`.
2. The access page withholds submission history until successful verification.
3. The user proves access with their email plus access code, or with OIDC plus the access code when OIDC is required.
4. The response page shows instructions, expiration, and any existing response that can be updated until expiration.
5. Server-managed responses are decrypted server-side into the edit field after successful access.
6. Client-encrypted responses require the extra password to decrypt in the browser. After successful browser decryption, the same extra password is held only in page memory and reused when saving the update during that page session.
7. Saving the response updates the existing request, clears failed-attempt state, records audit and metric events, and keeps the response encrypted according to the selected mode. Existing browser protection cannot be downgraded. Review targets the submitted version and a new edit reopens the item. Response access and extension stop at expiry.

### Cleanup

`ExpiredShareCleanupService` runs on an interval from `Share:CleanupIntervalSeconds`, with a minimum of 15 seconds. It deletes expired shares through `IShareStore` and expired information requests through `IInformationRequestStore`, records audit events when deletions happen, and updates metrics for expired and expired-unused items.

## Authentication and Authorization

The application uses cookie authentication for sessions. Cookies are HTTP-only, `SameSite=Lax`, and configured with a secure policy of `Always`. Session lifetime and sliding expiration are configured through the `Application` section.

Each local cookie carries a security stamp checked against the enabled database account on every request. Pending second-factor cookies have a fixed ten-minute lifetime. The shared LoginAttempts table reserves attempts before verification. A successful password check preceding MFA refunds only its own attempt. A revision check prevents a stale completion from clearing newer failures.

The supported identity paths are:

- Initial admin seeded into an empty local directory from `AdminAuth:Username` and `AdminAuth:PasswordHash`.
- Database-backed local users managed by administrators.
- Optional OIDC users when `OidcAuth:Enabled=true`.

OIDC claims are normalized into application role claims. Configured admin and user groups map to role names from `OidcAuth:AdminRoleName` and `OidcAuth:UserRoleName`, defaulting to `Admin` and `User`.

Authorization policies are:

- `AdminOnly`: requires the admin role.
- `UserOrAdmin`: allows users and admins to create/manage their permitted shares.
- `AuditAccess`: allows admins and users with the built-in auditor role to access audit data.

When OIDC is enabled, non-local visits to the local login page are redirected to external login. Local admin login remains available only from local requests.

## Secret Protection

All providers use `PasswordCryptoService` for newly stored share secrets, partner responses, TOTP secrets (pending and confirmed), and SMTP passwords. Browser-encrypted data gets the same outer layer. The service uses Bouncy Castle for [ML-KEM-1024](https://csrc.nist.gov/pubs/fips/203/final) and .NET for authenticated encryption.

Each `SS2$` value contains Base64-encoded salt (16 bytes), nonce (12), authentication tag (16), ML-KEM encapsulation (1,568), and AES-256-GCM ciphertext. A fresh salt and PBKDF2-SHA512 with 210,000 iterations derive a 64-byte root from the deployment passphrase. HKDF-SHA512 expands the root with a dedicated label to reproduce the record’s ML-KEM key pair. The writer encapsulates a fresh shared secret. The reader decapsulates it. HKDF-SHA512 combines the shared secret and root with a separate AES label. GCM authenticates the format version and purpose, including whether the payload is browser-encrypted.

The passphrase is the single root of trust. This application-specific construction provides no independent second key or forward secrecy. Anyone with the database and passphrase can decrypt the server layer. A strong randomly generated passphrase remains essential. This change covers application secrets at rest. TLS, WebAuthn and password hashing have separate security properties.

The reader accepts legacy unprefixed PBKDF2-SHA256/AES-GCM values and validated browser JSON in the original browser modes. New-format authentication failures never fall back to a legacy reader. Reading existing encrypted records does not rewrite them.

Client-encrypted shares and information-request responses use Web Crypto in `wwwroot/js/share-client-encryption.js`. The browser derives an AES-GCM key from the extra password with PBKDF2-SHA256, encrypts the secret or response locally, and submits a JSON payload containing version, algorithm, KDF metadata, salt, nonce, and ciphertext. The extra password is never sent to the server. For information-request updates, a successfully used response decryption password can be retained only in browser memory for the current page session so the user can save the edited response without typing it again.

Client-side encryption protects stored data from database readers, backups, and operators who cannot alter delivered client code. It does not protect against a server or administrator that can change the JavaScript served to the browser.

Admin and local-user passwords are hashed independently from share encryption. Current admin password hashes prefer Argon2id and fall back to scrypt if Argon2id is unavailable. Legacy PBKDF2-SHA256 hashes remain accepted for compatibility.

## Operational Concerns

Startup fails fast for validated options such as `AdminAuth:PasswordHash`, application path base, timezone, and database resilience settings. `Encryption:Passphrase` is required by `PasswordCryptoService` and must be configured before server-managed secret encryption is used. Startup also verifies connectivity or applies migrations before serving requests.

The `/health` endpoint performs a live database connectivity check.

The middleware pipeline adds these security headers to every response:

- `Content-Security-Policy`
- `X-Frame-Options`
- `X-Content-Type-Options`
- `Referrer-Policy`

HTTPS redirection is controlled by `Application:EnableHttpsRedirection`, allowing deployments behind a TLS-terminating reverse proxy to choose the appropriate setting.

For production hardening and deployment details, see `SekuraShare/CONFIGURATION.md`.

## Extension Points

Common changes should fit these existing boundaries:

- Add a storage provider by implementing `IShareStore`, `IInformationRequestStore`, audit sink/reader support, and registration in `DatabaseRegistrationExtensions`.
- Add new persisted database-backed behavior through `SekuraShareDbContext`, provider-specific migrations, and focused service interfaces.
- Add new audit-producing behavior by calling `IAuditLogger` with a stable operation name.
- Add new user-facing workflows through MVC controllers, view models, and Razor views while keeping secrets out of logs and model errors.
- Add new runtime settings through options classes for static configuration, or through `SystemConfiguration` when the setting must be editable at runtime.

## Non-Goals

The app is not a general password manager. It is designed for temporary, recipient-bound secret transfer with expiry, auditability, and revocation.

The browser-side encryption mode is not an end-to-end security boundary against a malicious or compromised web server. Its design goal is reducing exposure of stored secrets in the database, backups, and normal server-side storage paths.
