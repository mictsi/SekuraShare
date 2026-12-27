# SekuraShare 0.8.0 application review

Reviewed 27 December 2026 at `cbd9d99`. This assessment covers UI and accessibility, user journeys, security, personal data, product priorities and operations. A coordinator reconciled the findings. The original findings and code locations describe that commit. The fixes below are included in SekuraShare 0.9.0.

## Remediation and validation

The application changes cover all 17 findings. Follow the [upgrade checklist](RELEASE_NOTES.md#v090) before enabling traffic. The new defaults affect access to old links, creator email and [history retention](../SekuraShare/CONFIGURATION.md#logging-and-retention).

| Findings | Changes |
| --- | --- |
| 01, 05, 09, 10 | Editors keep raw text out of native submissions and preserve drafts through retries. Protected responses cannot downgrade. Retrieval checks browser readiness before releasing the record. Reveal and hide remain available after unlock. |
| 02, 03, 14, 17 | Stable owner IDs, approved Entra objects, administrator review of unresolved records, one-time account bootstrap, separate pending sign-in and time-limited enrollment replace the previous identity assumptions. |
| 04, 06, 16 | Recipient deletion requires a short-lived receipt. One conditional database operation decides each release or revocation. Active records use the selected lifetime, expiry ends access immediately and request revocation explains the permanent deletion. |
| 07, 08 | Auditor-only users can enter from the home page and export without sharing privileges. Both views filter in the database with calendar boundaries in the configured time zone. JSON streams all matches. |
| 11, 12, 13 | Only aggregate usage counters are recorded. Cleanup prunes history in batches. Public pages explain privacy and hide submission history before verification. Notices are separate, queued and redacted. Creator mail requires administrator confirmation of the saved address. |
| 15 and visual follow-up | Labeled authenticator setup fields, removed printing of setup secrets and corrected layout, focus, contrast and expiry selection cues. |
| Configuration and operations | Removed token diagnostics, limited application logging and hardened passkey removal. Added deployment checks, shared session keys, schema readiness, isolated restore and offline rotation procedures. |
| Reliability and scale | Writes are no longer replayed blindly. A unique release marker resolves a lost commit acknowledgment. Dashboards page metadata in the database and cleanup runs in bounded batches. |

The three product experiments are available for usability testing. Senders can copy a link-only invitation or share a secret without a username. A revised response reopens its review task. Interviews and adoption measurements remain outstanding.

### Checks after the fixes

- The Release run passed 121 tests. Both provider-specific tests skipped in that run passed separately against disposable PostgreSQL 17 and SQL Server 2022 instances. Coverage includes populated upgrades, a lost commit acknowledgment, concurrent access, expiry, legacy assignments, audit role restrictions and daylight saving boundaries.
- Local HTTPS sessions in Chromium and Firefox covered script failures, encryption retries, keyboard use and narrow layouts. Sampled accessibility checks found no remaining axe violations. The new email confirmation form also passed a Chromium check at widths from 320 to 1440 CSS pixels.
- In a local SQLite run the oldest match remained available in the list and JSON after 5,000 newer events. After retrieval and deletion there were no remaining share rows or recipient email matches in audit and detailed metrics. The share route was absent from sampled application stdout. A loopback SMTP capture received three separate notices for the confirmed creator and two administrators without the recipient address, access code or link.
- With 10,000 synthetic 4 KiB records, the second of 200 dashboard pages loaded in 119 ms and process resident memory increased by 2,848 KiB in one run. Filtering located the last record. Results depend on the host and workload.
- Local checks included container replacement, a login across restarts, schema failure, isolated restore, passphrase rotation and an offline simulation of the App Service script. The operator still needs to validate live Entra, hardware passkeys, Azure settings, production SMTP, proxy logging, exports and backup retention. Independent address checks and assistive technology sessions require people.

## Original 0.8.0 assessment

**Original recommendation for 0.8.0 — hold wider use for sensitive data.** First make browser protection safe when scripts fail, bind actions to the right identity, and make the promised lifetime and single-use behavior reliable. Check deployment-specific risks before enabling the affected features. Resolve both audit issues before relying on the application for complete audit reporting.

## What we verified before the fixes

- The Release test suite passed **95 of 95** with `dotnet test SekuraShare.sln --no-restore -c Release -m:1`.
- Local HTTPS sessions used a published Release build, temporary SQLite databases, synthetic accounts and dummy secrets. Browser findings below were reproduced in Chromium and Firefox. The audit volume, deletion and logging checks used Chromium.
- At widths of 320, 390, 768, 1024 and 1440 CSS pixels, none of nine sampled pages overflowed the document horizontally. These covered user creation, users, audit, mail, settings, profile, authenticator setup and both creation forms. At 1440 pixels axe-core flagged two unlabeled controls in authenticator setup. This sample supplements the [earlier UI review](UI_REVIEW.md).
- **Source** findings trace code paths. **Conditional** findings depend on configuration or failure scenarios. Neither establishes that an incident occurred. No live Entra, mail, cloud deployment, production logs, hardware passkeys, external database servers, restore drills, assistive technology sessions or user interviews were involved. This is an engineering review, with no compliance certification or independent evaluation of cryptographic algorithms.

Source paths below are relative to [SekuraShare](../SekuraShare/) unless prefixed with `../`. Priorities indicate when to address the finding. P0 blocks wider use of the affected flow, P1 belongs in the next corrective release, and P2 covers follow-up improvements.

## P0 · Protect the handoff and enforce access rules

### 01 · Protected submissions can include the raw secret

**Browser and source · Frontend and backend.** With the encryption script unavailable and extra protection selected, the share form's native submission data contained the raw password and an empty encrypted payload. Inspection stopped before transmission. No plaintext storage was demonstrated. The partner response editor uses the same pattern. Server validation occurs after the data crosses the browser boundary. Response updates also choose protection mode from the submitted form.

Keep raw editor fields out of native submission by default. Enable submission only once the selected mode is ready. Refuse a downgrade of an already protected response on the server. Test missing, delayed and failed scripts, unavailable browser crypto, Enter-key submission and validation retries. Protected mode must either send only encrypted content or stop locally with the draft intact.

Evidence in `Views/Admin/Create.cshtml:61,130–165`, `Views/InformationRequest/Response.cshtml:74–109,145`, `wwwroot/js/share-client-encryption.js:267–324,485–562` and `Controllers/InformationRequestController.cs:135–151,369–390`.

### 02 · Entra-required access needs proof of sign-in origin

**Source · Identity team · Applies when Entra is enabled.** Both recipient flows check an authenticated principal and matching email. Local sign-in also supplies an email claim. Those checks alone do not establish that the identity came from the required provider.

Require a trusted sign-in source, validated issuer and approved recipient identity on the initial page, retrieval and every response update. Keep the access-code check. Cover a matching local email, pending second factor, wrong issuer, wrong recipient and the intended Entra account with valid and invalid codes. Follow [Microsoft's guidance on identity claims](https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference).

Evidence in `Controllers/ShareController.cs:70–96,132–162,297–304`, `Controllers/InformationRequestController.cs:67–95,229–253,457–464` and `Controllers/AccountController.cs:779–804`.

### 03 · Renaming or reusing an account can change ownership

**Source · Identity and data teams.** Listing and managing shares and requests rely on a creator string that can be a username or email. A rename can separate an owner from their records. Reusing the name can associate a different person with those records, including submitted responses.

Store the local user ID or a validated issuer and subject pair. Keep display names separate. Apply the same rule to notifications. Migrate only unambiguous records, provide an audited resolution path for others and preserve existing encrypted data. Verify rename, account recreation, identical local and external names, administrator access and legacy reads.

Evidence in `Controllers/AdminController.cs:64–69,185,247,483–492`, `Controllers/InformationRequestsController.cs:60–65,162,220,359–362,397–406` and `Services/DbLocalUserService.cs:335,354–376`.

### 04 · Deletion needs proof of successful retrieval

**Source · Backend.** The recipient deletion action accepts a share ID and an email used for audit attribution. It checks antiforgery and existence, but checks neither prior consumption nor the caller's right to remove that record.

Issue a short-lived, single-use receipt bound to the consumed record and retrieving session. Derive the actor on the server and make deletion conditional on consumed state. Verify premature, unrelated, valid and repeated requests. Preserve the separate owner revocation path. See [OWASP authorization guidance](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html).

Evidence in `Controllers/ShareController.cs:265–288` and `Services/DbShareStore.cs:120–122`.

### 05 · Check readiness before consuming a one-time share

**Browser and source · Frontend and backend.** With `site.js` unavailable, an ordinary share was consumed, the Show control failed and a second retrieval was unavailable. For browser-protected shares, the server also consumes the record before the browser attempts decryption. Sender confirmation omitted the extra-password reminder in both browsers.

Check the required scripts and browser capabilities before irreversible retrieval. Remind the recipient to have any separately supplied password ready. Explain when the link becomes unusable and how to request a replacement. Keep atomic single use and immediate clearing of the stored secret and code hash. Move optional mail delivery out of the response path. Describe the audit event as server release. It cannot establish successful viewing or saving.

Test a missing script, unsupported crypto, slow mail, interrupted delivery and concurrent opens. A failed readiness check must leave the share available. After server release, only one caller may receive the payload.

Evidence in `Views/Admin/Created.cshtml:51–72`, `Controllers/ShareController.cs:221–253`, `Services/DbShareStore.cs:79–94`, `wwwroot/js/share-client-encryption.js:359–395` and `../SekuraShare.Tests/WebIntegrationTests.cs:1608`.

### 06 · Honor the selected lifetime and decide when access ends

**Browser and source · Product, frontend and backend.** With the documented two-hour default, both creation forms switched to four hours. Without the encryption script, selecting one hour left the submitted share value at two. Extension also omits two hours and a missing value becomes one. Bind the actual choice directly, render any supported configured default, show the deadline and time zone, and reject missing or invalid values. Compare displayed, submitted and stored values at 1, 2, 4 and 168 hours, including validation retries and script failure.

**Product decision.** Partners are told their information is deleted after expiration. Owners can still open responses and extend expired requests until cleanup. The extension behavior is intentional today. Recommend a hard cutoff for everyone, with extension allowed only before expiry and physical deletion on the documented cleanup schedule. This changes existing behavior. If a grace period is required, define its duration and audience in advance. Test immediately before, at and after expiry with cleanup paused.

Evidence in `CONFIGURATION.md:172`, `Views/Admin/Create.cshtml:4–16,87–100`, `Views/InformationRequests/Create.cshtml:4–16,68–81`, `wwwroot/js/share-client-encryption.js:209–215,251–252`, `Views/InformationRequest/Access.cshtml:65`, `Views/InformationRequests/Details.cshtml:12–21,125–136` and `Controllers/InformationRequestsController.cs:208–229,240–264,331–355`.

## Checks required for affected configurations

| Priority and owner | Finding | Action and acceptance check |
| --- | --- | --- |
| P0 · Identity and operations | **Conditional.** OIDC token troubleshooting defaults off. When enabled it can copy available ID, access and refresh tokens into audit details, including exports. See `Program.cs:139,257–268,305,325`, `Options/OidcAuthOptions.cs:20` and `Services/AuditLogger.cs:58–80`. | Remove raw token diagnostics and use allowlisted reason codes. Check historical copies if this was enabled. Verify synthetic markers are absent from stored events, stdout, UI and JSON. Follow [OWASP logging guidance](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html#data-to-exclude). |
| P0 · Operations | **Local check.** A complete share route appeared in server stdout without the template logging override. Repeating the test with the template's ASP.NET Core Warning level suppressed it. See `../.env.template:121–123` and `Controllers/AccountController.cs:643`. | Make safe logging the application default. Exclude sensitive paths, return URLs, search parameters and raw exception details. Repeat checks at the proxy, application and telemetry sinks for both link types. |
| P0 · Identity | **Source.** Passkey verification can report success when the credential disappears before its final update. Removal does not rotate the session stamp in the service. See `Services/PasskeyService.cs:291–347` and `Controllers/AccountController.cs:349–365`. | Require a successful update of a current credential, invalidate affected sessions and preserve required second-factor policy. Test removal during sign-in, removal of the last key and both pending and active sessions. |
| P0 · Operations | **Conditional.** App Service settings change before build and the deployment requests a clean target. SQLite data inside that target may be lost. See `../scripts/deploy-appservice.ps1:312–378` and `../.env.template:38–44`. | Build and validate first. Require durable storage outside the deployment tree. Verify populated redeployment and a failed build without changing live settings. No cloud data loss was observed. |
| P0 · Operations | **Conditional.** Restoring an older database can restore an unexpired share's pre-consumption or pre-revocation state. See `CONFIGURATION.md:25` and `Services/DbShareStore.cs:79–94`. | Restore in isolation. Reconcile later invalidations or invalidate outstanding links before reopening. Drill a backup taken before consumption and revocation. Both links must remain unusable. |

## P1 · Correctness, privacy and usability

| ID and owner | Evidence and impact | Recommended change and acceptance check |
| --- | --- | --- |
| 07 · Authorization | **Browser.** An Auditor-only local account reached the audit route after login and was redirected back to login. Controller and action policies both apply. See `Controllers/AdminController.cs:13,272,341` and `Program.cs:337–339`. | Isolate audit actions under the audit policy. Verify auditors can list and export without gaining sharing privileges, regular users are denied and admins retain access. |
| 08 · Audit | **Local check.** An older matching event appeared in the list and JSON export. After adding 5,000 newer unrelated events, both returned zero matches under All logs. See `Controllers/AdminController.cs:94–108,285–295,346–353` and `Services/DbAuditStore.cs:51–55`. | Filter and count in the database before paging. Order by time and ID. Stream the full authorized export or label explicit limits. Recheck old matches, tied timestamps, totals, operation filters and dashboard counts beyond 5,000 events. |
| 09 · Browser privacy | **Browser.** After a successful decrypt and reveal, retrying with a wrong password left the secret visible and disabled Hide. See `wwwroot/js/share-client-encryption.js:374–395` and `wwwroot/js/site.js:322–335`. | Retire the unlock control after success or remask on retry. Hide must always work while content is visible. Test mouse, keyboard, error recovery and repeat reveal. |
| 10 · Request editor | **Browser.** Unlocking an existing protected response replaced text typed before unlock. See `wwwroot/js/share-client-encryption.js:617–637` and `Views/InformationRequest/Response.cshtml:91,145`. | Keep editing disabled until unlock completes. Never replace unsaved changes without confirmation. Verify delayed unlock, retry and concurrent edits without persisting plaintext drafts. |
| 11 · Privacy and data | **Local check.** After recipient deletion there were zero share rows, three audit records and two metrics records containing the synthetic recipient email. Cleanup skips both histories. See `Services/AuditLogger.cs:59–80`, `Services/DbUsageMetricsService.cs:68–110` and `Services/ExpiredShareCleanupService.cs:39–48`. | Keep aggregate metrics. Document purposes and retention periods for identifiable audit records, IPs, user agents, exports and backups. Minimize consumed-share metadata. Verify pruning on existing and new data while preserving aggregate counts. |
| 12 · Privacy and product | **Source.** The public request page reveals submission status and time before code verification. The privacy page contains placeholder text. See `Views/InformationRequest/Access.cshtml:16–40`, `Views/Home/Privacy.cshtml:6` and `../SekuraShare.Tests/WebIntegrationTests.cs:550–553`. | Reveal history after verification only. Update the existing expectation. Link a plain-language notice from public forms explaining who can see content, what browser protection covers, retention, logging and optional email. |
| 13 · Messaging | **Conditional.** Default SMTP subjects contain identifying information. Creator and administrator addresses can be visible together. See `Options/MailOptions.cs:15–18`, `Services/SmtpNotificationEmailService.cs:26–84` and `Services/DbLocalUserService.cs:605–626`. | Use a neutral subject, separate deliveries and verified current addresses. Check actual message headers and bodies with a capture transport. |
| 14 · Account management | **Source.** Startup can overwrite a seeded admin's password change or recreate the configured account after rename or deletion. See `Services/PlatformInitializationService.cs:28–31` and `Services/DbLocalUserService.cs:59–93,412–416,459–463`. | Choose one credential authority. If configuration owns this account, clearly explain and prevent unsupported edits. Test restart after reset, rename, disable and deletion. |
| 15 · Accessible setup | **Browser.** The authenticator manual key and provisioning URI lack associated labels. Print failed in both browsers. Chromium reported the inline handler blocked by CSP. See `Views/Account/TotpSetup.cshtml:13,41–46` and `Program.cs:457`. | Associate both labels. Remove Print or wire it through an approved external script with a sensitive-material warning. Retain the CSP. Test keyboard operation, accessible names and print preview with dummy data. |
| 16 · Destructive actions | **Source.** Revocation from the request list omits the permanent response deletion warning shown on details. See `Views/InformationRequests/Index.cshtml:130–132`, `Views/InformationRequests/Details.cshtml:148–150` and `Controllers/InformationRequestsController.cs:306`. | Use one confirmation that names the request and explains what will be deleted. Cancel must preserve the response and return focus. |
| 17 · Second-factor enrollment | **Source.** Pending sign-in uses a ten-minute cookie on the general authentication scheme. The separate pending authenticator key has a creation timestamp but setup and confirmation do not check its age. See `Controllers/AccountController.cs:810–829` and `Services/DbLocalUserService.cs:490–502,794–801`. | Limit pending sessions to enrollment and verification. Expire unconfirmed keys and invalidate them on password reset. Test a stale setup page and a fresh sign-in after reset. No access to role-protected admin pages was demonstrated. |

## Reliability and visual follow-up

- **P1 · Database writes.** The general retry loop includes writes. A connection failure after commit can make a successful consume look unsuccessful on retry. Simulate an uncertain commit, verify only one release and one count, and give the recipient an honest recovery message. See `Services/DatabaseResilience.cs:197–224` and `Services/DbShareStore.cs:84–108`. This failure was not simulated in this review.
- **P1 · Recovery and upgrades.** Document and rehearse passphrase rotation with legacy reads, new writes, outstanding codes, TOTP and SMTP settings. Keep the database recovery secret separate from backups. Persist and share ASP.NET Core Data Protection keys across replicas and test a login across restarts. See `CONFIGURATION.md:19–27,113`, `../docker-compose.yml:11` and [Microsoft's key persistence guidance](https://learn.microsoft.com/en-us/aspnet/core/security/data-protection/configuration/overview?view=aspnetcore-10.0#persisting-keys-when-hosting-in-a-docker-container).
- **P1 · Release validation.** Add a container startup check and populated upgrade tests against SQL Server and PostgreSQL. Verify schema readiness before serving traffic. Current checks include generated migration SQL and connectivity. See `../.github/workflows/build.yml:37–96`, `../SekuraShare.Tests/StorageRegistrationTests.cs:80–90` and `Services/DatabaseConnectivityHealthCheck.cs:28–40`.
- **P2 · Scale.** Project only needed columns and apply owner filters and paging in the database. Replace full share reads during cleanup with bounded operations. Measure memory and query latency on a large synthetic dataset. See `Controllers/AdminController.cs:60–95`, `Controllers/InformationRequestsController.cs:56–92` and `Services/ExpiredShareCleanupService.cs:45–48,65–67`.
- **P2 · Visual consistency.** The base CSS has a stray declaration, repeated 18rem body widths and a gradient without a property. Both browsers used the system font and no body background image. Rebuild the intended rule without the width restriction. Strengthen login field boundaries, placeholder and focus contrast, and add a non-color selection mark to expiry choices. Repeat narrow-screen and forced-colors checks. See `wwwroot/css/site.css:32–50,953–981,1365–1382`.

## Product experiments after the fixes

These are hypotheses for usability sessions with dummy data. Avoid collecting clipboard contents, recipient identifiers or secret text for measurement.

1. **Help senders finish delivery.** Offer a link-only invitation showing the deadline, sign-in requirements and whether the recipient can edit again. Keep the access code and any extra password separate. Observe whether a sender completes a two-channel handoff unaided. Start with `Views/Admin/Created.cshtml` and `Views/InformationRequests/Created.cshtml`.
2. **Make changed responses easy to find.** Add a review queue keyed to the existing response version. An explicit review clears that version and a later submission reopens it. Keep it useful without SMTP. Measure aggregate time to review and the share reviewed before expiry. Today partners are asked to make contact manually in `Views/InformationRequest/Submitted.cshtml:12–22`.
3. **Support a standalone secret.** Make username optional when sharing an API key or text. Omit empty fields on retrieval. Verify that users can finish without inventing account details and existing credential shares still work. See `ViewModels/AdminCreateShareViewModel.cs:14–17` and `Views/Share/Credential.cshtml:31–37`.

Defer attachments, bulk sending, automated SMS and secret recovery until interviews establish demand and the team assesses the added retention and abuse risks.
