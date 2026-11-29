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

- [x] Add valid `oauth-provider/plugin.json`.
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

**Status: implementation, review remediation, and independent final-delta approval complete; commit/PR/CI-gated merge pending**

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
- Initial authorization-code responses with `openid` include a five-minute ID token with nonce and authentication time when available. Refresh responses omit `id_token`, and sensitive responses carry `Cache-Control: no-store`.
- A temporary bootstrapped harness inside the authorized Pelican `v1.0.0-rc.4` PHP 8.5 image exercised the real League 9.5 grants, repositories, encrypted key service, and lcobucci JWT 5.6 services. All 13 live checks passed on PostgreSQL 16.15, MySQL 8.4.13, and MariaDB 11.4.14.
- Live checks cover concurrent code/refresh single use, collision retry, replay family revocation, exchange rollback, replay-revocation serialization, RS256 claims and scope, encrypted 3072-bit key persistence and POSIX permissions, initial-only ID tokens and `no-store`, access-token validation/revocation, and key rotation/JWKS retention/pruning.
- Final standalone verification on 2026-11-30 passes 352 tests on both runtimes: 2,116 assertions with five expected Windows-only skips on PHP 8.2.12, and 2,123 assertions with no skips in the Pelican Linux/PHP 8.5.13 image. The Windows skips cover two POSIX-permission tests and three symlink-privilege tests. Maximum-level PHPStan reports no errors across 35 source files; Pint passes all 87 PHP files; strict Composer validation and the locked dependency audit pass; all plugin PHP files pass syntax checks; `git diff --check` passes.
- The live harness is local research tooling and is not committed. These checks do not prove HTTP routes, browser consent/session/MFA behavior, Filament administration, discovery/UserInfo endpoints, or release readiness.
- Independent read-only review returned **With fixes**. Interrupted-rotation ambiguity, JWKS/pruning races, missing negative cryptographic and symlink coverage, and refresh-family ownership checks are remediated with regressions; the non-`fsync` durability limitation is explicitly documented. A fresh independent re-review returned **Approve** with no Critical or Important findings and one Minor finding: a dangling active-pointer symlink was treated as absent. The pointer link check now precedes missing-pointer recovery, with a Linux red/green regression and rerun standalone, static, dependency, syntax, and three-database live gates. A fresh independent review of the final symlink delta returned **Approve** with no outstanding blocker; its non-blocking test-breakdown wording was clarified.

## Phase 5 — HTTP endpoints and middleware

**Status: pending**

### Work

- [ ] Add `RouteServiceProvider` with explicit route groups.
- [ ] Implement discovery and JWKS controllers.
- [ ] Implement authorization and consent controllers/views.
- [ ] Implement token, revocation, and UserInfo controllers.
- [ ] Convert Laravel requests/responses to League PSR-7 messages.
- [ ] Add Laravel throttles and generic OAuth error responses.
- [ ] Add security headers and `no-store` response middleware.
- [ ] Add disabled-state middleware returning 404.
- [ ] Bind authorization session data to client, user, request fingerprint, and a 10-minute expiry.

### Acceptance criteria

- Authorization and consent require an authenticated Pelican web session and MFA.
- Discovery/JWKS are public but never expose secrets.
- Token/revocation/UserInfo bypass Pelican's authenticated API group but enforce protocol validation and strict throttles.
- Consent cannot be replayed, transferred between users/clients, or used after expiry.
- All redirects use pre-registered exact URIs.
- Endpoint tests cover success, invalid client, invalid grant, invalid scope, invalid PKCE, expired code, revoked token, and replay.
- Responses never contain stack traces, SQL details, raw keys, or raw token storage identifiers.

## Phase 6 — Filament administration

**Status: pending**

### Work

- [ ] Add client resource, form schema, table, and pages.
- [ ] Register `oauthClient` custom permissions and icon.
- [ ] Add `OAuthClientPolicy`.
- [ ] Add one-time secret display after creation.
- [ ] Add secret rotation action with explicit token revocation warning.
- [ ] Add redirect URI and scope editing with server-side validation.

### Acceptance criteria

- Only authorized administrators can list, view, create, update, or delete clients.
- Root administrators retain normal access.
- Client secrets are never rendered again after creation.
- Secret rotation invalidates tokens according to documented behavior.
- Filament tests verify authorization, validation, and secret visibility rules.

## Phase 7 — Commands, scheduling, and maintenance

**Status: pending**

### Work

- [ ] Add `oauth-provider:keys` command.
- [ ] Add `oauth-provider:prune` command.
- [ ] Schedule daily pruning without overlapping.
- [ ] Document key generation and rotation runbooks.

### Acceptance criteria

- Commands never print private keys or secrets.
- Pruning cannot delete the active signing key or keys still needed for unexpired tokens.
- Re-running commands is safe.
- Scheduling does not create overlapping pruning processes.

## Phase 8 — Integration and security verification

**Status: pending**

### Work

- [ ] Run full endpoint tests inside a PHP 8.4+ Pelican installation.
- [ ] Verify plugin install/update/uninstall and migration behavior.
- [ ] Verify Filament resource and permissions with real roles.
- [ ] Verify MFA and guest redirect behavior.
- [ ] Verify OIDC discovery/JWKS/UserInfo with an independent client.
- [ ] Exercise code exchange, refresh rotation, reuse detection, and revocation end to end.
- [ ] Run Composer audit, Pint, PHPStan/Larastan where configured, and secret scanning.
- [ ] Complete an independent security review of the final diff.

### Acceptance criteria

- No unmitigated high/critical dependency or application findings.
- Unit and integration results are recorded separately.
- External validation uses standard OAuth/OIDC behavior rather than only plugin-specific tests.
- Any remaining limitations are explicit and documented.

## Phase 9 — Release

**Status: pending**

### Work

- [ ] Remove runtime `meta` from `plugin.json`.
- [ ] Confirm manifest/package compatibility.
- [ ] Add installation and upgrade documentation.
- [ ] Add changelog and release checklist.
- [ ] Tag a semantic version only after maintainer approval.
- [ ] Publish a Pelican Hub package and update manifest if requested.

### Acceptance criteria

- Installable package contains no secrets, vendor dependencies, research data, or local environment files.
- Release assets match the tested source.
- Security contact, supported versions, and breaking-change notes are published.

## Definition of done

A feature is done only when:

- [ ] Its implementation matches the documented scope.
- [ ] Relevant unit/integration tests exist and pass.
- [ ] Inputs and authorization are validated server-side.
- [ ] Sensitive values are not logged or stored in plaintext.
- [ ] Error responses reveal no internal details.
- [ ] Documentation and this plan reflect the change.
- [ ] Verification limits are reported honestly.

## Next session starting point

Phase 4 implementation, review remediation, independent final-delta approval, and fresh standalone/live verification are complete. Commit, push, open a PR, and merge only after CI passes. After merge, create a new isolated Phase 5 worktree for HTTP endpoints and middleware; do not infer route, consent/session/MFA, discovery/UserInfo, or Filament behavior from protocol-level verification.
