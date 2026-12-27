# SekuraShare

[![Build](https://github.com/mictsi/SekuraShare/actions/workflows/build.yml/badge.svg)](https://github.com/mictsi/SekuraShare/actions/workflows/build.yml)

[SekuraShare 0.9.0](docs/RELEASE_NOTES.md#v090) is a secure exchange app built with ASP.NET Core (.NET 10 LTS). It runs two external-facing workflows behind one authenticated admin console:

- **Secure shares** — hand a password or other sensitive text to a recipient without leaving it in email, chat, or shared documents. An app user creates a share with a recipient, secret text, optional instructions, and an expiration time. The app generates a unique access link and a separate `10`-character one-time access code, so the link and code can be delivered through different channels. Recipients open the link, confirm their email, and enter the access code before the secret is shown. The first successful retrieval removes the stored secret and code hash. Save the secret before closing or refreshing the page.
- **Information requests** — collect information *back* from an external partner. App users create a request from the information-request console; the partner uses a secure link and a `15`-character access code to submit or update information until expiration. After verification, partners can unlock and edit protected responses. **Needs review** tracks new and revised submissions until the requester or an administrator marks that version reviewed.

After sign-in, `/Dashboard` opens a two-card start page for `Secure shares` and `Information requests`. For higher-sensitivity secrets or responses, optional browser-side extra-password encryption stores only an encrypted payload on the server.

Supported storage backends for both workflows and audit logs:

- SQLite
- SQL Server
- PostgreSQL

## Features

A full inventory is in [docs/FEATURES.md](docs/FEATURES.md). In brief:

- **Two workflows** — one-time secure shares (`/s/{token}`) and information requests (`/r/{token}`), each with expiring links, separate access codes, per-item failed-attempt pause, automatic cleanup, and optional browser-side encryption.
- **Access modes** — `Email + Code` or `Entra ID Required + Email + Code` (OIDC recipient verification).
- **Accounts and roles** — configured local admin, database-backed local users, and optional OIDC/Microsoft Entra ID SSO mapped to `Admin`, `User`, and `Auditor` roles.
- **Second factor** — authenticator app (TOTP) and passkeys (WebAuthn/FIDO2) for local accounts, with a sign-in method chooser, enrollment chooser, and admin reset.
- **Encryption** — ML-KEM-1024 and AES-256-GCM protect new secrets at rest on all three databases. Older entries remain readable. Password hashing uses Argon2id with a scrypt fallback, and access codes use HMAC-SHA256.
- **Auditing** — audit log with date/actor/operation filtering, search, paging, and JSON export, plus persisted usage-metric counters.
- **Operations** — Docker Compose lifecycle, Azure App Service deployment, timezone and path-base support, mail notifications, and a `/health` database probe.

## Repository layout

- `SekuraShare/` — web application project
- `SekuraShare.Tests/` — test project
- `Dockerfile` — container image definition
- `docker-compose.yml` — compose definition (service, port, data volume)
- `start-docker.sh` — build and run the app via Docker Compose (start/stop/clean)
- `start-linux.sh` / `start-win.ps1` — run the app locally with the .NET SDK
- `.github/workflows/build.yml` — CI workflow
- `docs/CHANGELOG.md` — changelog
- `docs/RELEASE_NOTES.md` — consolidated release notes
- `docs/flowDiagram.md` — user flow diagram

## Upgrading to 0.9.0

If you use 0.7.0 or earlier, read the [0.8.0 migration notes](docs/RELEASE_NOTES.md#v080) first. They cover the application rename, storage changes and encryption upgrade. Follow the [0.9.0 checklist](docs/RELEASE_NOTES.md#v090) before starting the new version.

Back up the database, stop older writers and apply migrations through `ReviewState` on every backend. Keep the existing encryption passphrase, public URL and passkey domain. Review [identity changes](SekuraShare/README.md#identity-changes-for-upgrades) and [retention settings](SekuraShare/CONFIGURATION.md#logging-and-retention) before starting. Check existing Entra invitations and unresolved owners under **Users → Review legacy access**. Old encrypted entries remain readable subject to access and expiration rules.

Use HTTPS and a browser with JavaScript and Web Crypto. Share creation and response editing depend on browser scripts. A retrieval requires a successful readiness check. The server releases a share only once, even if delivery fails. Send the link-only invitation, code and optional extra password separately.

## Quick start

Install the .NET 10 SDK with the 10.0.16 runtime or a newer .NET 10 servicing update. From the repository root, run `dotnet restore SekuraShare.sln --locked-mode` and `dotnet test SekuraShare.sln --no-restore` to verify the installation.

All configuration lives in `.env` files (ASP.NET `Section__Key=value` format). Copy the template, fill in the secrets, and start:

```bash
cp .env.template .env.dev

# Generate the admin password hash and put it in AdminAuth__PasswordHash
dotnet run --project ./SekuraShare -- hash-admin-password --password '<password>'

./start-linux.sh               # loads .env.dev, builds, and runs
./start-linux.sh .env.prod     # same but with production settings
```

On Windows use `./start-win.ps1` (`-EnvFile .env.prod` to override the default `.env.dev`).

## Run with Docker

`start-docker.sh` uses Docker Compose with raw env-file support. The non-root container stores SQLite in `sekurashare-data` and ASP.NET Core session keys in `sekurashare-keys`. Use the same key storage on all replicas of one deployment.

Copy the template, fill in the secrets, and start:

```bash
cp .env.template .env.prod     # compose reads .env.prod via env_file

# Generate the admin password hash and put it in AdminAuth__PasswordHash
dotnet run --project ./SekuraShare -- hash-admin-password --password '<password>'

./start-docker.sh start        # build image + run container on port 8080
./start-docker.sh stop         # stop the container
./start-docker.sh clean        # remove container + image, keep both volumes
./start-docker.sh clean --all  # also delete the database and session keys
```

Leave `SqliteStorage__ConnectionString` and `ASPNETCORE_URLS` unset for the image defaults of `/app/data/sekurashare.db` and port 8080. Before replacing an older container, verify its populated database is on the mounted volume and back it up. Alternatively, export just `AdminAuth__PasswordHash` and `Encryption__Passphrase` in the shell and skip the file — the container then runs on image defaults. A legacy `.env.docker` file is still read and overrides `.env.prod`.

Set `SEKURASHARE_PORT` to publish a different host port. When running behind a reverse proxy, configure trusted sources under `ForwardedHeaders` for client IP checks (see [SekuraShare/CONFIGURATION.md](SekuraShare/CONFIGURATION.md)).

For full configuration and usage instructions, see:

- [docs/FEATURES.md](docs/FEATURES.md)
- [docs/app-overview.md](docs/app-overview.md)
- [DESIGN.md](DESIGN.md)
- [docs/flowDiagram.md](docs/flowDiagram.md)
- [docs/CHANGELOG.md](docs/CHANGELOG.md)
- [docs/RELEASE_NOTES.md](docs/RELEASE_NOTES.md)
- [SekuraShare/README.md](SekuraShare/README.md)
- [SekuraShare/CONFIGURATION.md](SekuraShare/CONFIGURATION.md)

## Admin password hash

Generate an admin password hash (Argon2id, with scrypt fallback; legacy PBKDF2-SHA256 hashes remain valid) from the repository root with:

```powershell
./scripts/new-admin-password-hash.ps1
```

or with the .NET CLI:

```bash
dotnet run --project ./SekuraShare -- hash-admin-password --password '<password>'
```

Paste the output into `AdminAuth:PasswordHash`. Cleartext `AdminAuth:Password` is no longer supported.

The hash remains required at startup. An empty local user directory uses it to create the initial administrator. Manage subsequent password changes in **My profile** or **Users**. Restarting preserves account changes and deletion while the directory remains populated. Keep another enabled administrator for recovery.

## Security hardening

Beyond the share access controls described above, the app ships with:

- Second-factor sign-in for local accounts: authenticator app (TOTP) and passkeys (WebAuthn/FIDO2), with method chooser and admin reset (`Passkey` section)
- Built-in `Auditor` role and `AuditAccess` policy for read access to audit data without full admin rights
- Database-backed per-account throttling across password, authenticator and passkey sign-ins (`LoginThrottle`)
- Local session revocation on account changes, including password resets and role changes
- Startup validation of `Encryption:Passphrase` (minimum 15 characters, 32+ recommended)
- Access codes stored as keyed HMAC-SHA256 hashes
- SMTP password encrypted at rest; the admin mail form never echoes it back
- Optional trusted-proxy forwarded-header handling (`ForwardedHeaders` section)
- Configurable local login fallback when OIDC is enabled (`OidcAuth:LocalLoginFallback`: `LoopbackOnly`, `Always`, or `Never`)
- Container image runs as a non-root user

See [SekuraShare/CONFIGURATION.md](SekuraShare/CONFIGURATION.md) for details.

## Azure App Service deployment script

Configure **external SQL Server or PostgreSQL** before using `scripts/deploy-appservice.ps1`. Back up and migrate existing SQLite data first. The script refuses a live SQLite configuration and validates the published ZIP before making Azure changes. It creates or updates the Linux resources, applies settings and deploys without cleaning the target. See the [production guide](SekuraShare/CONFIGURATION.md) for recovery, upgrade and key storage procedures.

By default, the script reads `.env.prod` (override with `-EnvFile`) and pushes every `Section__Key=value` entry to App Service. The script also sets App Service-specific runtime values such as the environment, port binding, and startup command.

Example:

```powershell
./scripts/deploy-appservice.ps1 `
    -SubscriptionId "<subscription-id>" `
    -ResourceGroupName "rg-sekurashare-prod" `
    -Location "swedencentral" `
    -AppServicePlanName "asp-sekurashare-prod" `
    -WebAppName "app-sekurashare-prod"
```

The script prints the deployed app URL and Azure Portal URL on success.

## Release documentation

See [docs/RELEASE_NOTES.md](docs/RELEASE_NOTES.md) for release summaries and [docs/CHANGELOG.md](docs/CHANGELOG.md) for the full changelog.

## User flow

See [docs/flowDiagram.md](docs/flowDiagram.md) for the current user flow diagram.
