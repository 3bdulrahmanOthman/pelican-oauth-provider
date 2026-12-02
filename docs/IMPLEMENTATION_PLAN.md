# Implementation Plan

This document is the durable handoff for current and future development sessions. Update it whenever scope, status, or release readiness changes.

## Product goal

Allow a separate application to authenticate and provision users through a Pelican Panel installation using a standards-compliant OAuth 2.0 and OpenID Connect flow, without exposing unrestricted Pelican API credentials.

## Verified baseline

Research completed on 2026-11-28:

- Latest published Pelican release found: `v1.0.0-rc.4` (2026-11-19).
- Inspected Pelican `main` commit: `8af76db1ba6decf38187c9338861150979458958` (2026-11-26).
- Pelican targets PHP `^8.4 || ^8.5`, Laravel `^13.43`, and Filament `^5.11`.
- Pelican's global API middleware includes `auth:sanctum`; public OAuth routes need their own stateless route group.
- Pelican's `User` model has an immutable UUID suitable for OIDC `sub`.
- Pelican does not track a verified-email timestamp; the plugin must not claim an email is verified.
- No maintained Pelican OAuth/OIDC provider extension was found. Existing relevant plugins make Pelican a client of an external identity provider.
- `league/oauth2-server` is not bundled with Pelican; it will be declared through the supported `composer_packages` manifest field.
- League OAuth2 Server 9.5 enforces PKCE by default for public clients only; the plugin must additionally enforce it for confidential clients.

## Guiding constraints

- Plugin API version `1`.
- No Pelican core modifications.
- Administrator-managed clients only.
- Authorization-code and refresh-token grants only.
- PKCE `S256`, `state`, exact redirect matching, and explicit consent are mandatory.
- Private keys encrypted at rest; secrets and token identifiers stored only as hashes.
- Plugin-owned migrations, models, policies, and resources.
- Every security decision must have a test or a documented integration-test limitation.

## Phase 0 — Repository and specification

**Status: complete**

- [x] Verify existing Pelican plugins and provider capabilities.
- [x] Define provider/client direction and first-release scope.
- [x] Select League OAuth2 Server and `lcobucci/jwt`.
- [x] Document architecture, threat model, and testing strategy.
- [x] Create public GitHub repository and contribution infrastructure.
- [x] Add durable agent instructions in `AGENTS.md`.

## Phase 1 — Plugin scaffold and pure security primitives

**Status: complete (isolated unit verification; Pelican runtime integration pending)**

### Work

- [x] Add valid `plugin.json` at the repository root.
- [x] Add `OAuthProviderPlugin`, service providers, and config file.
- [x] Add Composer development metadata and committed lockfile.
- [x] Implement `RedirectUriValidator`.
- [x] Implement `PkceValidator` for `S256`.
- [x] Implement `ScopeRegistry`.
- [x] Implement client ID/secret generation and constant-time verification.
- [x] Implement key-file primitives with encrypted private-key storage.

### Acceptance criteria

- Plugin ID, folder, namespace, and class name match Pelican conventions.
- Unit tests prove exact redirect matching and rejection of fragments, userinfo, malformed URLs, control characters, and non-loopback HTTP URLs.
- Unit tests prove PKCE challenge/verifier format and S256 verification.
- Unit tests prove unknown scopes and client scope escalation are rejected.
- Unit tests prove secret hashing, generation, and constant-time verification.
- Unit tests prove encrypted key files contain no plaintext private key and JWKS exposes only public parameters.
- `composer test`, PHP syntax checks, and `composer audit` pass.

### Verification (2026-11-29)

- PHPUnit: 115 tests, 173 assertions, 1 skipped.
- The skip is the POSIX `0700`/`0600` permission assertion on Windows; Windows ACL behavior is not verified.
- Pint, PHP syntax checks, Composer audit, Composer validation, and max-level PHPStan over the pure security primitives pass.
- Independent review findings are covered by regressions: exact 43-character PKCE challenges, malformed percent escapes, weak restored RSA keys, and empty requested-scope lists.
- Not yet verified: Pelican plugin discovery/loading, Filament registration, the real Laravel `Crypt` adapter, migrations, sessions, MFA middleware, routes, or live OAuth endpoints. These require a PHP 8.4+ Pelican environment and must not be inferred from the unit results.

## Phase 2 — Database schema and Eloquent models

**Status: complete**

### Work

- [x] Add migrations for:
  - [x] `oauth_provider_clients`
  - [x] `oauth_provider_authorization_codes`
  - [x] `oauth_provider_access_tokens`
  - [x] `oauth_provider_refresh_tokens`
- [x] Add models with safe fillable attributes, hash-on-write credential handling, safe casts, UUID/identifier helpers, and atomic revocation methods.
- [x] Add indexes for hashes, expiry, revocation/consumption/rotation state, client/user relationships, and token families.
- [x] Add cascade behavior for deleted clients and users.
- [x] Add model factories or isolated test fixtures where practical.

### Acceptance criteria

- [x] Migration up/down tests pass on supported database engines used by Pelican.
- [x] Raw secrets and raw authorization/refresh token values cannot be retrieved from the database.
- [x] Revocation, expiry, and family queries have supporting indexes.
- [x] Deleted clients and users cannot leave usable token records behind.

### Verification (2026-11-29)

- Four ordered migrations and four Eloquent models are implemented.
- Isolated SQLite verification passes: 11 schema tests / 101 assertions and 49 model tests / 329 assertions.
- Full local suite: 175 tests / 603 assertions / 1 skipped Windows-only POSIX permission assertion.
- Independent re-review confirmed the six prior findings are resolved; its ordinary-index assertion weakness is fixed and regression-covered.
- Follow-up review hardening now rejects omitted, null, empty, short, long, and malformed confidential-client secrets while still permitting null secrets for public clients.
- Live Pelican verification passes on Pelican `1.0.0-rc.4`, Laravel `13.43.0`, PHP `8.5.13`, and PostgreSQL `16.15`. Real plugin install, enable, uninstall, and reinstall lifecycles discover and run all four migrations; uninstall removes only the OAuth tables.
- Live migration up/down, exact schema/index, hash-only persistence, serialization, case-sensitive client-ID, relationship, cascade, malformed-hash, and revocation checks pass on PostgreSQL and isolated MySQL `8.4.13` / MariaDB `11.4.14` databases. PostgreSQL also exercises the real `App\Models\User`; a two-connection probe confirms atomic first-revocation timestamps.
- Pint, PHP syntax checks, strict Composer validation, locked dependency audit, and the configured max-level PHPStan scope pass.
- Still outside Phase 2: Filament resources and permissions, HTTP middleware/routes, consent/session/MFA behavior, League repository concurrency and replay handling, and end-to-end OAuth/OIDC exchanges. A green schema/model phase does not imply those later controls are implemented.

## Phase 3 — League repositories and replay protection

**Status: implementation, acceptance verification, and independent review complete**

### Work

- [x] Implement client, scope, authorization-code, access-token, and refresh-token repositories.
- [x] Implement plugin-owned League entity classes.
- [x] Add request-scoped `OAuthContext` for validated exchange metadata.
- [x] Implement transactional single-use authorization-code exchange.
- [x] Implement refresh-token rotation and family reuse detection.
- [x] Persist authorization-code ID, nonce, auth time, and refresh-family ID for later token issuance.
- [x] Add a durable token-family anchor and serialize family revocation with descendant rotation.
- [x] Revoke token families in a new transaction after replay is detected, including replay of expired credentials.
- [x] Enforce stored redirect policy, exact loopback matching, mandatory PKCE/state, and thirty-calendar-day refresh lifetimes.

### Acceptance criteria

- [x] Concurrent redemption of one authorization code produces at most one successful exchange.
- [x] Authorization-code replay fails.
- [x] Refresh-token replay fails and revokes the whole family.
- [x] A failed transaction never commits new tokens.
- [x] Client, user, redirect URI, PKCE, scope, expiry, and revocation checks are all enforced server-side.
- [x] Repository integration tests prove rollback and post-transaction revocation behavior.

### Verification (2026-11-29)

- Standalone PHP 8.2 suite: 291 tests, 1,614 assertions, and one expected Windows-only POSIX permission skip.
- Pint, maximum-level PHPStan over the configured 28-file scope, strict Composer validation, locked dependency audit, PHP syntax checks, and `git diff --check` pass.
- A temporary bootstrapped harness inside the authorized Pelican PHP 8.5 image exercised the real League 9.5 grants and repositories on PostgreSQL 16.15, MySQL 8.4.13, and MariaDB 11.4.14.
- All nine live checks passed on each engine: concurrent code single use, collision retry without aborting the outer transaction, code-replay family revocation, concurrent refresh single use, refresh-replay family revocation, code-exchange rollback, refresh-exchange rollback, replay-revocation/descendant-rotation serialization, and RS256 access-token signature/issuer/scope behavior.
- The strengthened race proves the descendant reaches the contested family lock while replay revocation is paused, then receives `invalid_grant` after release on every engine.
- Review remediation added stored redirect policy validation, exact port matching for loopback redirects, explicit loopback HTTP opt-in, `P30D` refresh lifetimes, canonical S256 challenge rejection before consent, expired-credential replay handling, family anchors/locks, fail-closed family invariants, code-linked orphan-family recovery, original-exception preservation during cleanup failures, nested savepoints for all three credential inserts, and public-client redirect/PKCE proof validation before durable replay preflight.
- The live harness is local research tooling and is not committed. Its results do not prove HTTP routes, consent/session/MFA behavior, Filament administration, JWT key rotation, or end-to-end OIDC behavior; those remain later phases.
- A fresh independent re-review returned **Approve** with no findings or blockers. A targeted independent check of the final canonical-S256 and client-cascade delta also approved the change and verified mutation-sensitive regressions.

## Phase 4 — Signing keys and JWT services

**Status: complete, delivered, and merged (commit `abce22b`, PR #5, merge commit `8bc1b13`)**

### Work

- [x] Implement `JwtKeyService` with 3072-bit RSA key generation.
- [x] Encrypt private keys with Laravel `Crypt` before writing to disk.
- [x] Add active-key pointer, per-key `kid`, rotation, JWKS export, and retention pruning.
- [x] Implement RS256 access-token signing and validation.
- [x] Implement ID-token issuance for initial `openid` authorization-code exchanges only.
- [x] Add `OidcBearerTokenResponse` to attach `id_token` when appropriate.
- [x] Validate issuer, audience, algorithm, signature, time bounds, revocation, user, and client status.

### Acceptance criteria

- [x] Private keys never appear in source, logs, API responses, or JWKS.
- [x] Rotated keys remain available for validation until their retention window expires.
- [x] Unknown `kid`, wrong algorithm, wrong issuer/audience, expired tokens, and revoked tokens are rejected.
- [x] ID tokens include `iss`, `sub`, `aud`, `exp`, `iat`, and the authorization `nonce` when present.
- [x] Refresh responses do not contain an ID token.
- [x] JWT/JWK tests pass with real generated keys.

### Verification (2026-11-30)

- Real 3072-bit RSA generation, Laravel `Crypt` encryption, atomic reader-safe key/pointer writes, exclusive bootstrap/rotation/pruning/JWKS locks, interrupted-rotation reconciliation, fail-closed ambiguous recovery, strict malformed-storage handling, symlink rejection, retired-key retention, and safe pruning are covered by standalone tests. Atomic replacement is not claimed to be power-loss durable because file and directory `fsync` are not currently guaranteed.
- RS256 access-token validation fails closed for unknown keys, algorithms, tampered signatures, issuers, malformed or multiple audiences, time bounds, required claims, unknown/revoked tokens, client/user mismatches, revoked or cross-owner families, scope mismatches, malformed input, and oversized input. Dependency and storage failures become generic invalid-token errors.
- The real League grant-flow regression proves that a token issued after server construction uses the active key after rotation, and that the previous token still verifies with its retained key. This protects the per-token private-key snapshot from League's later startup-key assignment.
- Initial authorization-code responses with `openid` include a five-minute ID token with the exact authorization `nonce` when present. Phase 4 deliberately omitted `auth_time` because it had no trustworthy current-session login timestamp; Phase 5 adds a session-bound timestamp from Pelican's web `Login` event, uses it for `max_age` and initial ID-token `auth_time`, and requires reauthentication for `prompt=login` or `max_age=0`. Refresh responses omit `id_token`, and sensitive responses carry `Cache-Control: no-store`.
- A temporary bootstrapped harness inside the authorized Pelican `v1.0.0-rc.4` PHP 8.5 image exercised the real League 9.5 grants, repositories, encrypted key service, and lcobucci JWT 5.6 services. All 13 live checks passed on PostgreSQL 16.15, MySQL 8.4.13, and MariaDB 11.4.14.
- Live checks cover concurrent code/refresh single use, collision retry, replay family revocation, exchange rollback, replay-revocation serialization, RS256 claims and scope, encrypted 3072-bit key persistence and POSIX permissions, initial-only ID tokens and `no-store`, access-token validation/revocation, and key rotation/JWKS retention/pruning.
- Final standalone verification on 2026-11-30 passes 352 tests on both runtimes: 2,116 assertions with five expected Windows-only skips on PHP 8.2.12, and 2,123 assertions with no skips in the Pelican Linux/PHP 8.5.13 image. The Windows skips cover two POSIX-permission tests and three symlink-privilege tests. Maximum-level PHPStan reports no errors across 35 source files; Pint passes all 87 PHP files; strict Composer validation and the locked dependency audit pass; all plugin PHP files pass syntax checks; `git diff --check` passes.
- The live harness is local research tooling and is not committed. These checks do not prove HTTP routes, browser consent/session/MFA behavior, Filament administration, discovery/UserInfo endpoints, or release readiness.
- Independent read-only review returned **With fixes**. Interrupted-rotation ambiguity, JWKS/pruning races, missing negative cryptographic and symlink coverage, and refresh-family ownership checks are remediated with regressions; the non-`fsync` durability limitation is explicitly documented. A fresh independent re-review returned **Approve** with no Critical or Important findings and one Minor finding: a dangling active-pointer symlink was treated as absent. The pointer link check now precedes missing-pointer recovery, with a Linux red/green regression and rerun standalone, static, dependency, syntax, and three-database live gates. A fresh independent review of the final symlink delta returned **Approve** with no outstanding blocker; its non-blocking test-breakdown wording was clarified.

## Phase 5 — HTTP endpoints and middleware

**Status: implementation, automated acceptance verification, and independent re-review complete; browser validation unavailable; not production-ready**

### Work

- [x] Add `RouteServiceProvider` with explicit route groups.
- [x] Implement discovery and JWKS controllers.
- [x] Implement authorization and consent controllers/views.
- [x] Implement token, revocation, and UserInfo controllers.
- [x] Convert Laravel requests/responses to League PSR-7 messages.
- [x] Add Laravel throttles and generic OAuth error responses.
- [x] Add security headers and `no-store` response middleware.
- [x] Add disabled-state middleware returning 404.
- [x] Bind authorization session data to client, user, request fingerprint, and a 10-minute expiry.
- [x] Add disabled-only application-key rotation maintenance commands and an operator runbook.

### Acceptance criteria

- [x] Authorization and consent require an authenticated Pelican web session and MFA.
- [x] Discovery/JWKS are public but never expose secrets.
- [x] Token/revocation/UserInfo bypass Pelican's authenticated API group but enforce protocol validation and strict throttles.
- [x] Consent cannot be replayed, transferred between users/clients, or used after expiry.
- [x] All redirects use pre-registered exact URIs.
- [x] Endpoint tests cover success, invalid client, invalid grant, invalid scope, invalid PKCE, expired code, revoked token, and replay.
- [x] Application-key maintenance commands refuse enabled mode, preserve clients and key metadata, support previous-key decryption, and document intentional opaque-grant invalidation.
- [x] Responses never contain stack traces, SQL details, raw keys, or raw token storage identifiers.

### Verification (2026-11-30)

- Windows/PHP 8.2.12: 566 tests, 4,786 assertions, and five expected platform skips. Linux/PHP 8.5.13 with the same Laravel 12/Testbench Core 10 harness: 566 tests and 4,793 assertions with no skips. Pint passes 141 PHP files, maximum-level PHPStan reports no errors across 68 source files, and strict Composer validation, locked dependency audit, PHP syntax checks, secret-pattern scanning, and `git diff --check` pass.
- Real Pelican Laravel 13.43.0 HTTP-kernel verification passes for guest/session authentication, CSRF, MFA, consent, authorization-code exchange, access/refresh/ID tokens, UserInfo, discovery/JWKS, revocation, disabled-state behavior, and sensitive `no-store` headers.
- A separate real-Pelican OIDC harness passes form-encoded authorization POST and strict Origin validation, `prompt=none`, `prompt=login`, CSRF-protected confirmation before authenticated GET reauthentication, fresh/stale/zero `max_age`, trusted `auth_time`, same-user/same-client `id_token_hint` binding, access-token hint rejection, opaque GET/POST reauthentication resumes, guest resumes with no user binding, and uniform rejection of `claims`, `request`, and `request_uri`.
- Real Pelican console verification passes for disabled-only grant invalidation and signing-key re-encryption, including previous-key continuity, unchanged JWK/metadata, idempotence, client preservation, opaque-grant invalidation, and rollback.
- Independent-review remediation rejects Pelican's CSRF-excluded `remote`/`daemon` issuer prefixes, including case and percent-encoded variants, while allowing those names below a safe issuer root. Cache prevention now wraps the disabled guard for sensitive routes. OIDC interoperability remediation adds POST/Origin handling, prompt/max-age/authentication-time semantics, ID-token-hint binding, unsupported-parameter rejection, and opaque resume handles without weakening CSRF-protected consent.
- Follow-up re-review remediation preserves opaque raw `state`/`nonce` values, accepts registered redirect queries during POST Origin validation, adds CSRF-protected confirmation before GET reauthentication logout, confines token/revocation credentials to form bodies, distinguishes ID-token hints from access tokens, evicts resume records only on creation, and corrects authentication-time documentation.
- The PHP 8.2/Laravel 12 Testbench lane remains the local harness; the Linux lane repeats it on PHP 8.5 without skips, while real Pelican Laravel 13 behavior is verified separately by the HTTP-kernel and console harnesses. A separate Testbench 11 lane was not added because it cannot run on the development host and the real Pelican lane provides stronger target-runtime evidence.
- A fresh independent re-review of the complete Phase 5 diff returned **Approve** with no Critical or Important findings. Its two Minor findings were a stale test-count figure (corrected) and optional discovery-metadata completeness (`code_challenge_methods_supported`, `prompt_values_supported`, and additional `claims_supported` entries), deferred as a non-blocking interoperability follow-up. Real-browser consent, login/session, MFA, console-error, and network validation remain unavailable because Qoder's Browser surface did not attach and the Playwright connector disconnected before completing the flow; HTTP-kernel success is not reported as browser validation or release readiness.

## Phase 6 — Filament administration

**Status: implementation, automated acceptance verification, and independent review remediation complete; not production-ready**

### Work

- [x] Add client resource, form schema, table, and pages.
- [x] Register `oauthClient` custom permissions and icon.
- [x] Add `OAuthClientPolicy`.
- [x] Add one-time secret display after creation.
- [x] Add secret rotation action with explicit token revocation warning.
- [x] Add redirect URI and scope editing with server-side validation.

### Acceptance criteria

- [x] Only authorized administrators can list, view, create, update, or delete clients.
- [x] Root administrators retain normal access.
- [x] Client secrets are never rendered again after creation.
- [x] Secret rotation invalidates tokens according to documented behavior.
- [x] Filament tests verify authorization, validation, and secret visibility rules.

### Verification (2026-11-30)

- Windows/PHP 8.2.12: 587 tests, 4,977 assertions, five expected platform skips. Linux/PHP 8.5.13 with the same Laravel 12/Testbench Core 10 harness: 587 tests, 4,984 assertions, no skips. Pint passes 151 PHP files; maximum-level PHPStan reports no errors across 70 analyzed source files; strict Composer validation, locked dependency audit, syntax checks, and `git diff --check` pass.
- Real Pelican `v1.0.0-rc.4` (Laravel 13.43.0, Filament 5.11.4, PHP 8.5.13) harnesses pass for resource/permission/policy registration, real-role authorization including root-admin bypass, one-time secret creation and notification, rotation revocation scoped to the rotated client, create/edit page delegation and validation mapping, rotation-action behavior, and form/table schema construction with no secret exposure. Admin routes register under `admin/oauth-clients`; the installed manifest is preserved and the plugin stays enabled.
- Rotation behavior is documented in `ARCHITECTURE.md` and `THREAT_MODEL.md`: rotating a confidential client's secret transactionally revokes all of that client's token families, access tokens, refresh tokens, and pending authorization codes; public or revoked clients cannot rotate.
- The host PHPStan analyzer excludes `src/Filament` because Filament 5 requires PHP 8.4+; the real-Pelican harnesses provide the target-runtime evidence for that layer. Real-browser validation remains unavailable and is not claimed.
- Independent review returned **With fixes** (no Critical findings). Remediation: name/description limits now count characters (`mb_strlen`) to match Filament and MySQL semantics, with a multibyte regression; create/edit pages fail closed on tampered non-string/non-array/non-boolean input instead of type-juggling casts; the edit action is hidden for revoked clients; the redundant scopes separator was removed; the rotation modal, architecture, and threat model now state the bounded in-flight issuance race (surviving access tokens expire within one hour; refresh requires the new secret) instead of an absolute revocation guarantee; and the one-time-secret documentation now describes Filament's cache-backed notification transit instead of claiming the secret is never stored. Issuance-side locked credential re-verification is tracked as Phase 8 work. SQLite unit tests cannot exercise `lockForUpdate` semantics; the real-database harnesses cover rotation revocation but not concurrent issuance timing.

## Phase 7 — Commands, scheduling, and maintenance

**Status: implementation, automated acceptance verification, and live Pelican harness complete; browser validation unavailable; not production-ready**

### Work

- [x] Add `oauth-provider:keys` command (`--generate`, `--rotate`, status table; never prints key material; mutually exclusive flags).
- [x] Add `oauth-provider:prune` command (per-category counts, generic failures).
- [x] Schedule daily pruning without overlapping (`daily()->withoutOverlapping()` via `callAfterResolving(Schedule::class)`).
- [x] Document key generation and rotation runbooks (`SECURITY.md`, `ARCHITECTURE.md`, `THREAT_MODEL.md`).

### Acceptance criteria

- [x] Commands never print private keys or secrets.
- [x] Pruning cannot delete the active signing key or keys still needed for unexpired tokens (expiry plus grace; retired keys retained for at least 3,660 seconds).
- [x] Re-running commands is safe (idempotent deletes and key operations; reruns report zero deletions).
- [x] Scheduling does not create overlapping pruning processes (cache-backed mutex).

### Verification

- Windows/PHP 8.2.12: 615 tests, 5,233 assertions, five expected platform skips. Linux/PHP 8.5.13 in the Pelican image: 615 tests, 5,240 assertions, no skips. Pint passes 158 files; maximum-level PHPStan reports no errors; strict Composer validation and locked audit pass.
- A live PHP 8.5.13/Laravel 13.43.0/Filament 5.11.4 harness passed 37 checks covering command registration, schedule registration, key generation/rotation/status output, pruning inside a rolled-back transaction, generic failure handling, and manifest preservation; `schedule:list` shows the daily prune task.
- `CredentialPruner` deletes credential rows only after `expires_at < now - grace` (default 86,400 seconds), keeps revoked-but-unexpired refresh tokens, removes families only when unreferenced and older than the cutoff, prunes retired keys past retention while never deleting the active key, and runs chunked deletes in one transaction with key pruning in a separate failure domain.
- An independent review returned **Approve with minor notes**. Remediation: driver-returned identifiers are normalized from native integers or numeric strings with fail-closed rejection of anything else (so PostgreSQL stringified bigints cannot abort pruning permanently); a chunk that matches rows but deletes none now fails closed instead of spinning; the prune command commits and reports credential counts before key pruning, so a key-store failure exits non-zero without discarding committed credential deletions; the status table uses an ASCII placeholder instead of an em dash; and a regression pins the 3,660-second retention floor as covering the one-hour access-token lifetime.
- The cutoff preserves the caller's timezone; an earlier `createFromTimestamp()` implementation forced UTC and was caught by a grace-zero regression test.
- Limitations: SQLite unit tests do not exercise the long-running scheduler daemon or filesystem lock contention; unattended scheduled execution over time and real-browser output are not claimed.

## Phase 8 — Integration and security verification

**Status: verification complete — every integration, security-review, audit, static-analysis, and lifecycle item is verified; only the deferred release actions (tagging, Hub publication) remain, both awaiting maintainer action**

### Work

- [x] Run full endpoint tests inside a PHP 8.4+ Pelican installation. The 623-test suite runs green in the Pelican PHP 8.5.13 image; live HTTP discovery/JWKS/UserInfo/token and live end-to-end flows also pass (see `docs/TESTING.md`, Phase 8).
- [x] Verify plugin install/update/uninstall and migration behavior. Migrations are reversible on real PostgreSQL (up/down verified in a scratch schema). A full lifecycle cycle was additionally run against the staging panel after a verified `pg_dump` backup: disable refused all protocol requests (discovery 404); re-enable restored 200; the installed folder was synced 0.1.0 → 0.2.0; `p:plugin:uninstall --delete` dropped all five plugin tables and removed the folder (discovery 404, plugin gone from `p:plugin:list`); the database was restored from the backup (5 tables back) and the release-form folder reinstalled with `p:plugin:composer` + `p:plugin:install` (enabled, 0.2.0, discovery 200, prune schedule registered, active signing key intact). One operational note: `--delete` leaves the plugin folder owned by root, so the follow-up `install` needs `chown www-data:www-data` on the folder — recorded in INSTALL.md.
- [x] Verify Filament resource and permissions with real roles. Live `Role::getPermissionList()` exposes the `oauthClient` group (`viewList`/`view`/`create`/`update`/`delete`), the model icon resolves, and the resource loads with list/create/edit pages; authorization semantics were covered in Phase 6.
- [x] Verify MFA and guest redirect behavior. Live route inspection confirms authorization/consent/reauthentication routes carry `web`, `auth:web`, MFA, and throttling, while token/jwks/discovery/userinfo require no session. A real Playwright browser run additionally confirmed the guest is never shown the consent form and that a real login redirects correctly; the interactive MFA challenge itself was not driven.
- [x] Verify OIDC discovery/JWKS/UserInfo with an independent client. Live HTTP returns valid discovery, JWKS, no-store UserInfo/token errors, and `firebase/php-jwt` (third-party) verifies ID and access tokens against the published JWKS while rejecting tampered and foreign-signed tokens.
- [x] Exercise code exchange, refresh rotation, reuse detection, and revocation end to end. A live harness drove the real AuthorizationServer and database on PostgreSQL: code exchange, ID-token issuance, code replay rejection, refresh rotation without a new ID token, and family revocation on refresh reuse all behaved correctly.
- [x] Re-verify client credentials under a row lock inside token issuance to close the bounded secret-rotation race window documented in Phase 6. `OAuthTokenExchange::run()` already wraps the whole League exchange in one transaction and `validateClient()` is its first step, so the client read now uses `lockForUpdate()` on that path only. Unit tests assert the read happens inside the caller transaction (SQLite cannot lock); the live PostgreSQL harness proves real `for update` SQL, no lock on the authorization path, and a second session blocking until commit. `ARCHITECTURE.md` and `THREAT_MODEL.md` updated to remove the former "bounded window" caveat.
- [x] Run Composer audit, Pint, PHPStan/Larastan where configured, and secret scanning. Composer strict validation and locked audit report no advisories; Pint passes all files; PHPStan at maximum level reports no errors; a tracked-file scan finds no private keys, `APP_KEY` values, long base64 blobs, `.env`, or `vendor/` content; the full suite is 632 tests / 5,369 assertions (5 expected Windows skips).
- [x] Complete an independent security review of the final diff. An independent reviewer audited the final merged plugin against every binding security requirement and returned **Approve with minor notes** (zero Critical/Important findings; three documentation-level minors, all applied: the intentional authorize-endpoint CSRF exemption is now documented inline, the lock-order invariant texts include the client→code→family sequence, and the `id_token_hint` expiry-grace intent is commented). A second round of real-browser testing found and fixed one genuine defect the static review could not see — the static `form-action 'self'` CSP blocked every consent redirect (see `docs/TESTING.md`); an independent review of that fix also returned Approve with minor notes, and its one substantive residual (unvalidated host characters in the CSP interpolation) was closed with a strict host allow-list plus hostile-host, IPv6, and case-folding regressions.

### Acceptance criteria

- No unmitigated high/critical dependency or application findings.
- Unit and integration results are recorded separately.
- External validation uses standard OAuth/OIDC behavior rather than only plugin-specific tests.
- Any remaining limitations are explicit and documented.

## Phase 9 — Release

**Status: release-ready — all release artifacts, packaging rules, security gates, and the full install/update/disable/uninstall lifecycle are verified on the live panel; the tag awaits maintainer approval and the maintainer will publish the Pelican Hub package personally**

### Work

- [x] Remove runtime `meta` from `plugin.json` (the committed manifest is already the release form; Pelican injects `meta` only into the installed copy).
- [x] Confirm manifest/package compatibility. `id` matches the folder name, `api_version` is `1`, `panel_version` is `^1.0.0-rc.4`, and no `.env`, `vendor/`, keys, storage, or archives are tracked.
- [x] Add installation and upgrade documentation (`INSTALL.md`), plus corrected README status/endpoint listing.
- [x] Add changelog and release checklist (changelog updated through Phase 8; `docs/RELEASE_CHECKLIST.md` present).
- [ ] Tag a semantic version only after maintainer approval. (Blocked on maintainer decision; the tested commit is `main` after this change is merged.)
- [ ] Publish a Pelican Hub package and update manifest if requested. (The maintainer will publish the Hub package personally; the repository manifest is already in release form with no `meta`.)

### Acceptance criteria

- Installable package contains no secrets, vendor dependencies, research data, or local environment files.
- Release assets match the tested source.
- Security contact, supported versions, and breaking-change notes are published.

## Definition of done

A feature is done only when:

- [x] Its implementation matches the documented scope. Grants `authorization_code` + `refresh_token` only, scopes `openid`/`profile`/`email`, admin-managed clients, no Pelican core changes — all confirmed by tests and the live lifecycle.
- [x] Relevant unit/integration tests exist and pass. 632 host unit tests / 5,369 assertions; live PostgreSQL e2e harness; live HTTP endpoints; real-browser 25/25.
- [x] Inputs and authorization are validated server-side. Request bounds, PKCE S256, exact redirects, consent binding, auth/MFA/throttles on browser routes, server-side scope registry.
- [x] Sensitive values are not logged or stored in plaintext. Hashed credentials and token identifiers, `Crypt`-encrypted keys, class-name-only error logging, one-time secret display, secret scanning clean.
- [x] Error responses reveal no internal details. Generic protocol errors and no-store headers verified live (no vendor/SQL/paths).
- [x] Documentation and this plan reflect the change. README, INSTALL, SECURITY, ARCHITECTURE, THREAT_MODEL, TESTING, CHANGELOG, and this plan updated alongside the implementation.
- [x] Verification limits are reported honestly. Limitations (interactive MFA challenge not driven, unattended scheduler over time, storage-durability caveat, clean-panel archive install pending publication) are stated explicitly and not claimed as verified.

## Next session starting point

Phase 5 implementation and automated acceptance verification are complete in `.worktrees/phase-5-http-endpoints-middleware` from merged Phase 4 commit `8bc1b13`. Both runtime lanes pass 566 tests; real Pelican Laravel 13 HTTP-kernel, OIDC, and maintenance-command harnesses also pass. Review remediation added bounded requests, safe disabled boot, trusted OIDC authentication-time handling, cross-client revocation safety, validated authorization-error redirects, disabled-only application-key rotation commands, CSRF-safe issuer-prefix validation, disabled sensitive-response `no-store` coverage, form-encoded authorization POST with strict Origin validation, prompt/max-age/ID-token-hint handling, and opaque one-time login/reauthentication resumes. A fresh independent re-review returned **Approve** with no Critical or Important findings. Real-browser consent/login/session/MFA validation is still unavailable because Qoder's Browser surface did not attach and the Playwright connector disconnected; do not treat the HTTP-kernel result as browser validation or release readiness.
