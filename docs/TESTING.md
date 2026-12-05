# Testing Strategy

## Test layers

### 1. Isolated unit tests

Run with PHP 8.2+ and the plugin's Composer development dependencies. These tests cover pure security behavior without booting Pelican:

- Redirect URI registration and exact matching.
- PKCE challenge/verifier validation and S256 verification.
- Scope parsing, supported scopes, and client allowlists.
- Client ID/secret generation, hashing, and verification.
- Encrypted key-file storage and JWKS output.
- JWT and ID-token claim, signature, `kid`, issuer, audience, time-bound, revocation, and initial-only issuance tests.
- League entity adapters, repository checks, secure grant ordering, exact redirects, replay preflight, refresh lifetimes, family invariants, and transaction boundaries.

Preferred command:

```bash
cd .  # repository root is the plugin folder
composer test
```

### 2. Isolated database and model tests

Run with PHP 8.2+ and the plugin's standalone Illuminate development dependencies. These tests use in-memory SQLite, the real plugin migrations and Eloquent models, and a test-only Pelican user-model fixture. They cover:

- Migration up/down order, the durable token-family anchor, and exact hash-only credential columns.
- Unique, foreign-key lookup, expiry, revocation, and token-family indexes.
- Client/user cascades and authorization-code pruning with `nullOnDelete`.
- Boolean, JSON, and datetime casts and hidden credential hashes.
- SHA-256 hash-on-write through virtual raw credential attributes, safe mass assignment, persisted-digest validation, and raw-value exclusion from serialization.
- Refresh-family UUID defaults and plugin-owned relationships.
- Expiry, revocation, consumption, rotation, usability, and atomic idempotent revocation across stale model instances.
- MySQL/MariaDB-only `utf8mb4_bin` collation for case-sensitive client IDs, checked through SQL grammar dry runs.

These checks do not prove Laravel 13, Pelican, MySQL, MariaDB, or PostgreSQL compatibility. SQL grammar dry runs do not replace live migration, uniqueness, and lookup tests on those engines.

### 3. Repository integration tests

Run against the database engine used by the target Pelican installation. These tests cover:

- Migrations and rollbacks.
- Case-sensitive `client_id` uniqueness and exact lookup on MySQL and MariaDB, including case-variant identifiers.
- Client secret hash persistence.
- Authorization-code single-use redemption.
- Concurrent code exchange.
- Refresh-token rotation.
- Refresh-family reuse detection and revocation.
- Expiry and pruning queries.
- Cascade behavior for deleted clients and users.

### 4. HTTP harness tests

Run with the PHP 8.2 development lane and Orchestra Testbench Core. These tests exercise real Laravel routing, session, CSRF, authentication, middleware, controller, response, and exception behavior against the plugin providers:

```bash
cd .  # repository root is the plugin folder
vendor/bin/phpunit tests/Http
```

They cover discovery, JWKS, authorization, consent, token exchange, revocation, UserInfo, disabled-state handling, cache headers, generic errors, throttling, and request bounds. This Laravel 12/Testbench lane is not a substitute for PHP 8.4+ Pelican integration on Laravel 13 or real-browser consent/session/MFA validation.

### 5. Maintenance command and application-key rotation tests

Run the real console commands and encrypted key store through the HTTP harness's Laravel container:

```bash
cd .  # repository root is the plugin folder
vendor/bin/phpunit tests/Console
```

These tests verify that both commands refuse to run while OAuth is enabled, grant invalidation is transactional and idempotent, client registrations survive, active and retired signing keys re-encrypt through `APP_PREVIOUS_KEYS`, public JWKs and key metadata remain unchanged, keys still load after the previous key is removed, and decryption fails closed without required key material. They also prove that changing the application key changes League's HKDF-derived payload key and prevents old opaque ciphertext from decrypting. As with the HTTP lane, this does not replace target Pelican runtime verification.

### 6. Pelican integration tests

Require a real Pelican development installation running PHP 8.4 or 8.5. Pelican deliberately skips plugin loading in its default unit-test mode, so plugin integration requires explicit bootstrap or an installed development panel.

Verify:

- Plugin install, update, disable, and uninstall lifecycle.
- Migration discovery and ordering.
- Filament resource registration.
- Custom permissions and policy enforcement.
- Guest redirect to Pelican login.
- CSRF and MFA enforcement.
- Disabled-state 404 behavior, including successful panel boot with OAuth disabled and a malformed issuer.
- Public routes not inheriting `auth:sanctum`.
- Session binding and consent expiry.
- Commands and scheduled pruning.
- Disabled-only grant invalidation and signing-key re-encryption command registration.
- `APP_PREVIOUS_KEYS` continuity, unchanged JWKS/key metadata, and a fresh OAuth flow during application-key rotation.
- Intentional rejection of old League-encrypted codes and refresh tokens after application-key rotation.

### 7. End-to-end protocol tests

Use an independent OAuth/OIDC client, not only internal helpers:

- Discover issuer endpoints.
- Fetch JWKS and cache keys by `kid`.
- Perform authorization-code exchange with PKCE.
- Validate ID-token signature and claims, including nonce.
- Call UserInfo with allowed scopes.
- Rotate refresh tokens.
- Detect refresh replay and revoke the family.
- Revoke access and refresh tokens.
- Present valid access and refresh tokens to a different authenticated client and verify empty HTTP 200 with no revocation side effects.
- Verify token responses are not cacheable.

## Required security test cases

### Redirect validation

- Accept exact HTTPS registrations.
- Reject userinfo, fragments, control characters, backslashes, malformed URLs, and non-loopback HTTP.
- Accept explicit loopback HTTP development URIs.
- Reject path, host, scheme, port, and query mismatches at authorization time.
- Redirect a post-validation `invalid_scope` error to the exact registered URI with the original `state`, no hint, and no raw scope; keep pre-validation redirect errors direct.

### Request bounds and consent state

- Reject raw query strings over 65,536 bytes and more than 32 raw query parameters before route throttling.
- Reject actual or declared bodies over 32,768 bytes, non-numeric or oversized `Content-Length`, and more than 32 combined raw query/form parameters before token throttling.
- Return generic `invalid_request` JSON with `Cache-Control: no-store, private` for bound failures.
- Reject UserInfo GET bodies, non-empty POST bodies, parsed form input, and uploads while preserving an empty POST.
- Accept UserInfo credentials only through the Bearer authorization header, not query or form parameters.
- Cap pending consent records at ten per session, preserve all existing records on rejection, and restore capacity after consumption or expiry.
- Send genuinely empty UserInfo GET requests in tests; Laravel's `getJson()` helper supplies a literal `[]` body and therefore exercises the rejection policy.

### PKCE

- Require `code_challenge` and `code_challenge_method=S256`.
- Reject `plain`.
- Reject invalid challenge and verifier lengths/characters.
- Reject a verifier that does not match the challenge.
- Enforce PKCE for confidential clients as well as public clients.

### Client secrets

- Generated values have sufficient entropy.
- Only SHA-256 hashes are stored.
- Verification is constant-time.
- Empty, malformed, and incorrect secrets fail.

### JWT and keys

- Sign with the active key and include a valid `kid`.
- Reject unknown `kid`, wrong algorithm, invalid or tampered signature, wrong issuer, malformed or multiple audiences, missing/future time claims, expired tokens, and revoked tokens.
- Require stored token, client, user, scope, and refresh-family ownership state to match the signed claims.
- Reject malformed and oversized JWTs with generic errors.
- Reconcile interrupted rotation without selecting an ambiguous key, and serialize JWKS export with pruning.
- Keep retired public keys until no unexpired token requires them.
- Never expose private parameters in JWKS.
- Encrypted key files contain no plaintext private key.

### Replay and revocation

- One authorization code succeeds at most once under concurrent requests.
- Reused codes fail.
- A refresh token succeeds once and rotates.
- Reuse revokes every token in the family.
- Replay revocation survives transaction rollback.
- Revoked clients cannot issue or refresh tokens.

### Claims

- `sub` is the Pelican user UUID.
- Profile claims appear only with `profile`.
- Email claims appear only with `email`.
- No `email_verified: true` claim is emitted without a verified source.
- Nonce is propagated to the initial ID token.

## Quality gates

Before merging:

```bash
cd .  # repository root is the plugin folder
composer test
composer lint
composer analyse
composer validate --strict
composer audit --locked
```

Also run PHP syntax checks over all plugin PHP files. The configured maximum-level PHPStan command covers `src/Console`, `src/Entities`, `src/Repositories`, `src/Grant`, `src/Providers`, `src/Services`, `src/ResponseTypes`, `src/Contracts`, `src/Exceptions`, and `src/Http`; Eloquent models and migrations are verified by runtime database tests and syntax checks instead.

## Phase 2 verification (2026-11-29)

### Isolated local checks

- PHPUnit: 175 tests, 603 assertions, 1 skipped Windows-only POSIX permission assertion.
- Schema slice: 11 tests, 101 assertions on in-memory SQLite plus MySQL, MariaDB, and PostgreSQL grammar dry runs for client-ID collation. The isolated rollback test invokes each migration's `down()` directly because the standalone Illuminate harness omits Laravel's console/filesystem components; real Laravel migrator rollback is covered by the live Pelican lifecycle checks below.
- Model slice: 49 tests, 329 assertions on in-memory SQLite, including confidential-client secret invariants and public-client null-secret support.
- Pint, PHP syntax checks, strict Composer validation, locked dependency audit, and configured PHPStan analysis pass.

### Live Pelican and database checks

- Pelican `1.0.0-rc.4`, Laravel `13.43.0`, PHP `8.5.13`, PostgreSQL `16.15`.
- Pelican discovered, installed, enabled, uninstalled, and reinstalled the plugin through its real lifecycle. All four ordered migrations ran; uninstall removed only the four OAuth tables and preserved Pelican users and roles.
- A bootstrapped integration harness inside the Pelican container verified exact columns and indexes, hash-on-write, hidden hashes, malformed-hash rejection, JSON casts, real `App\Models\User` relationships, client/user cascades, and stale-instance revocation. Fixture data was rolled back and the OAuth tables were left empty.
- The same harness passed migration up/down and model checks on isolated MySQL `8.4.13` and MariaDB `11.4.14` databases, including distinct uppercase/lowercase 43-character client IDs and exact lookups.
- A separate two-connection PostgreSQL probe confirmed that a stale model instance cannot replace the first revocation timestamp.
- These live checks do not verify Filament resources, HTTP routes, consent, sessions, MFA, League repository concurrency, replay handling, or end-to-end OAuth/OIDC behavior; those remain later-phase work.

## Phase 3 verification (2026-11-29)

### Isolated local checks

- PHPUnit: 291 tests, 1,614 assertions, 1 skipped Windows-only POSIX permission assertion.
- Pint, maximum-level PHPStan across the configured 28-file scope, PHP syntax checks, strict Composer validation, locked dependency audit, and `git diff --check` pass.
- These checks cover real standalone Illuminate models/repositories and League grants, but do not prove Laravel 13/Pelican HTTP integration or database-engine concurrency.

### Live Pelican and database checks

- A temporary bootstrapped harness ran inside the authorized Pelican PHP 8.5.13 image against Pelican `1.0.0-rc.4`, Laravel `13.43.0`, and League OAuth2 Server `9.5.0`.
- PostgreSQL `16.15`, MySQL `8.4.13`, and MariaDB `11.4.14` each passed the same nine checks: concurrent authorization-code single use, authorization-code collision retry preserving the outer transaction, code-replay family revocation, concurrent refresh single use, refresh-replay family revocation, authorization-code exchange rollback, refresh exchange rollback, replay-revocation/descendant-rotation serialization, and RS256 access-token signature/issuer/scope behavior.
- The family-lock race paused replay revocation after it acquired the durable family lock, then waited until the descendant worker reached its own family `FOR UPDATE` query. After release, the descendant completed that contested query and was rejected with `invalid_grant`; no active access token or usable refresh token remained on any engine.
- Collision retry injected a duplicate authorization-code identifier and then successfully retried inside the same outer transaction. This specifically verifies the nested savepoint behavior that prevents PostgreSQL's unique violation from aborting the exchange.
- The temporary harness is local research tooling outside the repository. It does not change the shared Pelican installation and must not be committed.

### Review remediation coverage

- Stored redirect arrays are policy-validated; one unsafe registration makes the client unusable.
- Redirect matching is exact, including loopback ports; loopback HTTP is disabled unless explicitly enabled for development.
- Both grants use `P30D`, with a January 31 calendar-boundary regression distinguishing it from `P1M`.
- Authorization validation rejects malformed S256 challenge lengths, characters, and noncanonical base64url padding bits before consent, preventing issuance of codes that cannot be redeemed.
- Expired consumed codes and expired rotated refresh tokens preflight durable replay state before League rejects their opaque payloads.
- Cross-client expired replay does not revoke the legitimate family, and client authentication precedes required PKCE-verifier validation.
- Public-client replay requires the exact redirect binding and a valid S256 verifier before durable preflight; missing or incorrect proof leaves the legitimate family active, while a valid replay revokes it.
- Code-only replay recovers family identifiers through durable access-token links when a family anchor is missing.
- Missing family anchors fail closed during issuance and refresh, while replay handling still revokes orphaned token rows and preserves the original protocol exception even if revocation or logging fails.
- Deterministic family locks serialize replay revocation with descendant rotation without locking an entire OAuth client.

These results do not verify HTTP routes, consent, sessions, MFA, Filament resources, live plugin lifecycle with migration `005`, key rotation/JWKS, ID-token issuance, or end-to-end OIDC behavior. Those remain later-phase work. A fresh independent Phase 3 re-review returned **Approve** with no findings or blockers; its targeted final delta check also passed focused tests, Pint, syntax, and whitespace validation.

## Phase 4 verification (2026-11-30)

### Isolated checks

- Windows/PHP 8.2.12: 352 tests, 2,116 assertions, and five expected platform skips covering two POSIX-permission tests and three symlink-privilege tests.
- Linux/PHP 8.5.13 in the Pelican `1.0.0-rc.4` image: the same 352 tests and 2,123 assertions pass with no skips, including POSIX permission and key-directory, key-record, and dangling active-pointer symlink rejection coverage.
- Maximum-level PHPStan across the configured 35-file source scope, Pint across 87 PHP files, PHP syntax checks, strict Composer validation, locked dependency audit, and `git diff --check` pass.
- Mutation checks confirmed that removing RS256 signature enforcement fails the public-key HS256 and tampered-signature tests, while removing strict time validation fails missing/future/expired time-claim tests.

### Live Pelican and database checks

- The local harness ran in the authorized Pelican PHP 8.5.13 image with Laravel `13.43.0`, League OAuth2 Server `9.5.0`, lcobucci JWT `5.6.2`, and Defuse PHP Encryption `v2.4.0`.
- PostgreSQL `16.15`, MySQL `8.4.13`, and MariaDB `11.4.14` each passed all 13 protocol/key checks: the nine Phase 3 concurrency/replay/signature checks, including expanded Phase 4 RS256 claim validation, plus four additional checks for encrypted key persistence/permissions, initial-only ID-token claims/`no-store`, access-token validation/revocation, and signing-key rotation/JWKS retention/pruning.
- The temporary harness is local research tooling outside the repository. These checks do not prove HTTP routes, browser consent/session/MFA behavior, Filament administration, discovery/UserInfo endpoints, production key operations, power-loss durability, or release readiness.

### Review remediation coverage

- Interrupted rotations reconcile every non-selected unretired key; missing-pointer recovery accepts exactly one unretired candidate and fails closed when multiple candidates are indistinguishable.
- JWKS export holds the same exclusive lock as pruning, with deterministic failure-injection tests for key creation, pointer switching, retirement, and JWKS storage failures.
- Committed regressions cover HS256/public-key confusion, tampered RS256 signatures, missing and future time claims, malformed/multiple audiences, database expiry, missing stored tokens, cross-owner refresh families, malformed/oversized JWTs, and symlinked key storage.
- Access-token validation requires the refresh family to belong to the same client and user as the token.
- The re-review's dangling active-pointer symlink finding is fixed by checking `is_link()` before missing-pointer recovery. Its regression failed on Linux before the fix and passes afterward; the full standalone suite and all 13 live checks were rerun on the final source.
- Atomic writes are documented as reader-safe but not `fsync`-durable; power-loss guarantees remain an operational/storage concern.

## Phase 5 verification (2026-11-30)

### Isolated host checks

- Windows/PHP 8.2.12 with Laravel 12/Testbench Core 10: 566 tests, 4,786 assertions, and five expected Windows-only skips covering two POSIX-permission tests and three symlink-privilege tests.
- Pint passes all 141 PHP files. Maximum-level PHPStan reports no errors across 68 source files. Strict Composer validation, the locked dependency audit, PHP syntax checks, repository secret-pattern scans, and `git diff --check` pass. No dedicated secret-scanning service is configured in the repository; the scan checked tracked source and documentation for private-key blocks and credential-like assignments and found no matches.
- These checks prove the plugin's standalone and Laravel 12 HTTP-harness behavior, not Pelican's Laravel 13 runtime or browser behavior.

### Target Pelican checks

- The release-manifest suite passes in the authorized Pelican `1.0.0-rc.4` container on Linux/PHP 8.5.13 using the plugin's Laravel 12/Testbench Core 10 development harness: 566 tests and 4,793 assertions, with no skips. This repeats the host harness on Linux/PHP 8.5 and removes the Windows-only skips; it is not itself a Laravel 13 test lane.
- A temporary HTTP-kernel harness using Pelican's real Laravel `13.43.0` application, routes, session store, authentication guard, CSRF middleware, and MFA middleware verifies guest login redirect, session creation, MFA enforcement, consent rendering, missing-CSRF rejection, authorization-code issuance, token exchange, ID-token issuance, UserInfo, discovery/JWKS, revocation/family revocation, and disabled-state 404 responses.
- The same harness verifies that `/remote`, `/daemon`, mixed-case and percent-encoded reserved issuer prefixes are rejected, `/identity/remote` remains valid, and all six sensitive disabled endpoint variants retain `Cache-Control` containing `no-store`. Pelican's global middleware may append additional cache directives; the security requirement is the presence of `no-store`.
- A separate real-Pelican OIDC harness verifies form-encoded authorization POST, exact Origin validation, JSON/query-mixing rejection, `prompt=none`, `prompt=login`, CSRF-protected confirmation before authenticated GET reauthentication, fresh/stale/zero `max_age`, trusted ID-token `auth_time`, same-user/same-client `id_token_hint` binding, access-token hint rejection, opaque GET/POST reauthentication resumes, guest resumes with a null user binding, and uniform rejection of `claims`, `request`, and `request_uri`.
- A separate real-console harness verifies command registration, enabled-mode refusal, transactional and idempotent grant invalidation, client preservation, `APP_PREVIOUS_KEYS` decryption, active/retired signing-key re-encryption, unchanged public JWKs and metadata, previous-key removal, intentional League opaque-payload invalidation, and database rollback.
- The release manifest was used only for manifest tests, then the backed-up installed manifest with Pelican's `meta` object was restored before HTTP-kernel and console verification. Temporary harnesses and generated keys remain outside the repository and are not committed.

### Review remediation and remaining limits

- Reserved issuer prefixes are rejected because Pelican rc.4 excludes `remote/*` and `daemon/*` from CSRF verification. This prevents a supported issuer configuration from placing consent beneath that exclusion.
- Cache prevention now wraps the disabled-state guard for sensitive routes, so disabled authorization, consent, token, revocation, and UserInfo responses cannot lose the required `no-store` policy.
- OIDC interoperability remediation adds form-encoded authorization POST with strict Origin validation, `prompt`/`max_age` handling, a trusted session-bound web-login timestamp for `auth_time`, client/user-bound `id_token_hint` validation, and uniform rejection of unsupported `claims`, `request`, and `request_uri` parameters. Login and reauthentication redirects carry only a random one-time resume handle; original OAuth parameters remain in the session-backed record rather than the login URL.
- Follow-up remediation preserves raw OAuth `state`/`nonce` bytes, accepts registered redirect URIs with query components during POST Origin checks, requires CSRF-protected confirmation before an authenticated GET logs out the current device, restricts token/revocation credentials to form bodies, rejects access tokens as ID-token hints, evicts resume records only when creating a new request, and corrects authentication-time storage documentation. Regression coverage includes whitespace-only state, invalid/expired/wrong-user resumes, confirmation CSRF failures, query-string credentials, and access-token hint rejection.
- A fresh independent re-review of the complete Phase 5 diff returned **Approve** with no Critical or Important findings; its only code-related Minor finding (optional discovery-metadata completeness) is deferred as a non-blocking interoperability follow-up. Real-browser consent, login/session, MFA, console-error, and network validation remain unavailable because Qoder's Browser surface did not attach and the Playwright connector disconnected before completing the flow; the HTTP-kernel result is not browser evidence.
- The PHP 8.2 host cannot run Testbench Core 11, which requires PHP 8.3+ and Laravel 13. The project retains the existing PHP 8.2/Laravel 12 harness for local compatibility and uses the real Pelican Laravel 13 container for target-runtime evidence. A separate Testbench 11 lane was not added because it cannot run on the development host and would duplicate the target-runtime lane without adding Pelican-specific middleware, Filament, or browser coverage.

## Phase 6 verification (2026-11-30)

### Isolated local checks

- Windows/PHP 8.2.12: 587 tests, 4,977 assertions, and five expected platform skips. Linux/PHP 8.5.13 with the same Laravel 12/Testbench Core 10 harness inside the Pelican image: 587 tests and 4,984 assertions with no skips.
- Pint passes 151 PHP files; maximum-level PHPStan reports no errors across 70 analyzed source files (the Filament layer is excluded from the host analyzer because Filament 5 cannot load on PHP 8.2); strict Composer validation, locked dependency audit, PHP syntax checks, and `git diff --check` pass.
- New standalone coverage: client administration creation/update/rotation validation, secret hashing and one-time return, transactional rotation rollback, rotation revocation scoped to the rotated client, policy-to-permission mapping with root-admin bypass and no cross-user leakage, provider registration of the policy/permissions/icon, and the administration binding honoring `allow_loopback_http`.

### Live Pelican checks

- Two temporary bootstrapped harnesses inside the authorized Pelican `v1.0.0-rc.4` PHP 8.5.13 image (Laravel 13.43.0, Filament 5.11.4) pass all checks: admin-panel resource and plugin discovery, real `Role::getPermissionList()`/`getModelIcon()` registration, Gate policy registration, root-admin access, restricted-role denial and granted-permission behavior (including `rotateSecret` mapping to the update permission), service creation with hash-only storage, rotation revoking the client's codes/access/refresh tokens while sparing another client, create-page delegation and one-time secret notification, validation-error field mapping, edit-page delegation and revoked-client guard, rotation-action configuration/visibility/closure, and real form/table schema construction (no secret fields or columns, immutable `confidential` flag on edit).
- Admin routes register as `admin/oauth-clients`, `admin/oauth-clients/create`, and `admin/oauth-clients/{record}/edit`; the installed plugin manifest is preserved and the plugin remains enabled after synchronization.
- The harnesses are local research tooling and are not committed. They do not prove real-browser rendering, Livewire network behavior, session/MFA interaction in a browser, or release readiness; browser validation remains unavailable.
- Review remediation adds a multibyte character-length regression, fail-closed page input guards, revoked-client edit visibility, and corrected rotation/notification documentation. SQLite unit tests cannot exercise `lockForUpdate` semantics, and no test claims to cover concurrent issuance during rotation; the bounded race window is documented as a Phase 8 hardening item.

## Phase 7 verification (2026-12-01)

### Isolated local checks

- Windows/PHP 8.2.12: 615 tests, 5,233 assertions, and five expected platform skips. Linux/PHP 8.5.13 with the same Laravel 12/Testbench Core 10 harness inside the Pelican image: 615 tests and 5,240 assertions with no skips.
- Pint passes 158 PHP files; maximum-level PHPStan reports no errors across the project's analyzed source set; strict Composer validation, locked dependency audit, PHP syntax checks, and `git diff --check` pass.
- New coverage: `CredentialPrunerTest` proves expiry-plus-grace deletion for codes, access tokens, and refresh tokens; retention of unexpired and recently expired rows; retention of revoked-but-unexpired refresh tokens so replay detection still works; token-family deletion only when no token references the family and the row is older than the cutoff; retired signing keys pruned only past retention while the active key is never deleted; a retired key still covering the one-hour access-token lifetime is kept at the 3,660-second floor; idempotent reruns reporting zero deletions; 1,005-row chunked deletes; primary-key normalization of native integers and numeric strings with fail-closed rejection of non-numeric, negative, and out-of-range identifiers; and rejection of a negative grace configuration. `KeysCommandTest` covers the empty-store status, idempotent `--generate`, `--rotate` retiring the previous key, rejection of combined flags, no key material in output, and generic failure text for a broken store. `PruneCommandTest` covers per-category counts, no hash leakage, live-token retention, generic failure text, and a key-store failure that still reports the already-committed credential counts. `PruneScheduleTest` asserts exactly one daily (`0 0 * * *`) non-overlapping schedule event for `oauth-provider:prune`.
- A provider-level regression pins the configured grace window and proves the cutoff preserves the caller's timezone. The first implementation built the cutoff with `createFromTimestamp()`, which forced UTC while credentials are compared against naive database datetimes in the process timezone; the grace-zero test failed and exposed the defect. The cutoff is now derived with `CarbonImmutable::instance($now)->subSeconds()`.
- SQLite unit tests exercise pruning logic but not the production scheduler daemon; that remains a real-runtime check. (The key store's mutual exclusion has since moved to a cache lock; see the 0.2.4 remediation section.)

### Live Pelican checks

- A temporary bootstrapped harness inside the authorized Pelican `v1.0.0-rc.4` PHP 8.5.13 image (Laravel 13.43.0, Filament 5.11.4) passed all 37 checks: all four `oauth-provider:*` commands are registered in the real console kernel; `oauth-provider:keys` reports an empty store, generates idempotently, rotates and retires the previous key, lists both key IDs, rejects combined flags, and never prints key material; `oauth-provider:prune` deletes only expired-beyond-grace fixtures and orphaned families inside a rolled-back transaction, keeps live rows, reports zero deletions on rerun, leaks no hashes, and exits generically non-zero with a broken key store; the scheduler contains exactly one daily non-overlapping prune event; and the installed manifest stays `enabled` with its `id` preserved.
- `php artisan schedule:list` shows `0 0 * * * php artisan oauth-provider:prune` on the real panel.
- The harness is local research tooling and is not committed. It does not prove unattended scheduler execution over time, browser rendering of command output, or release readiness.

## Phase 8 verification (2026-12-01, complete)

### Plugin lifecycle on the live panel

- After a verified `pg_dump` backup (`pg_restore --list` clean), the full lifecycle was run against the staging panel. `p:plugin:disable` flipped `meta.status` and the provider correctly refused all protocol requests (discovery `404`); re-enabling restored `200`. The installed folder (0.1.0, Phase 8 era) was then synced to the 0.2.0 release form. `p:plugin:uninstall oauth-provider --delete` removed the manifest entry, deleted the folder, and rolled back all five migrations — `information_schema` counted zero `oauth_provider_*` tables and discovery returned `404`.
- Recovery: `pg_restore --clean --if-exists` from the backup restored all five plugin tables plus panel data; the release-form folder was recopied, `p:plugin:composer` and `p:plugin:install` re-ran, and the panel came back fully healthy: `enabled` / `0.2.0`, discovery and JWKS serving, the daily prune schedule registered, and the active signing key intact (same `kid`). The pruning command ran and reported zero deletions.
- Operational note discovered and documented: `--delete` leaves the reinstalled plugin folder root-owned, so the subsequent `p:plugin:install` fails with `Permission denied` on `plugin.json` until `chown www-data:www-data` is applied. This is recorded in `INSTALL.md` so operators do not hit it blind.

### Client-credential rotation lock (race closed)

- `ClientRepository::validateClient()` now reads the client row with `lockForUpdate()` on the token-issuance path only. Because `OAuthTokenExchange::run()` already wraps the entire League exchange in one transaction and `validateClient()` is its first step, the row stays locked from validation until the newly issued tokens commit; a concurrent secret rotation locks the same row and cannot commit in between. The authorization read path is unchanged and does not lock.
- Unit coverage (`ClientRepositoryLockingTest`, 7 tests) asserts the security-relevant precondition on SQLite, which has no row locks: the client read executes inside the caller's transaction (so the lock is held until commit), the authorization path opens no transaction, unsupported grants are rejected before any client lookup, and a wrong secret still takes the locked read first.
- `OAuthReplayRevocationServiceTest` adds a deadlock-safety regression proving `TokenFamilyService::lockAll()` acquires shared family rows in sorted order. Mutation-tested: removing the `sort()` makes the test fail.

### Live PostgreSQL proof

- A bootstrapped harness inside the Pelican PHP 8.5.13 / Laravel 13.43.0 / PostgreSQL 16 image passed every check: token validation accepts a public client, token issuance emits a real `for update` read, the authorization path does not lock, session A acquires the row lock, session B (an independent PDO connection with `lock_timeout=750ms`) is blocked while session A holds the lock, and session B proceeds after commit. Panels run at `read committed` isolation, so this is the effective guarantee.

### Live end-to-end OAuth/OIDC flow

- A second bootstrapped harness drives the real `AuthorizationServer`, repositories, signing keys, and database (consent approved programmatically) inside a rolled-back transaction and passed 12 checks: authorization returns a code and preserves `state`; code exchange returns access and ID tokens and leaks no client secret; replaying the authorization code is rejected; refresh rotation returns a new refresh token and omits an ID token; reusing a rotated refresh token is rejected and revokes the whole family; and the revocation service accepts the access token.
- Limitation: the authenticated browser consent UI, login/session, MFA challenge, and console rendering are not exercised by either harness. Browser validation remains unavailable and is not claimed. The end-to-end harness approves consent programmatically, so it proves protocol behavior through the plugin's real services, not the rendered Filament/Blade pages.

### Independent OIDC client and live endpoints

- Real HTTP against the running panel (`http://localhost:18080`) returned `200` with `application/json` for `/.well-known/openid-configuration` and `/oauth/jwks`. Discovery advertises `authorization_code` and `refresh_token` grants, `S256`, `RS256`, the `openid`/`profile`/`email` scopes, and a `jwks_uri` under the advertised issuer.
- `GET /oauth/userinfo` without a token returns `401` with `WWW-Authenticate: Bearer realm="oauth-provider"`, body `{"error":"invalid_token"}`, and `Cache-Control: no-store, private`. A malformed token request returns `401 invalid_client` with the same no-store policy. JWKS is publicly cacheable (`no-cache, public`) as intended.
- A harness issued tokens through the plugin, then verified them with `firebase/php-jwt` — an independent third-party implementation, not the plugin's validator — against the JWKS fetched over HTTP. It confirmed ID-token signature validity, `iss`, `aud`, immutable-uuid `sub`, a five-minute-or-less lifetime, and no `email_verified: true`. A tampered ID token and an HS256 foreign-signed token both fail independent verification. Access tokens verify with the same key set and carry `sub` and `jti`.
- `auth_time` and `nonce` are intentionally absent when the consent controller is bypassed; the plugin only emits `auth_time` from a trusted login-session record and never fabricates it. This harness therefore asserts their honest absence rather than their presence.

### Migration lifecycle (real PostgreSQL)

- Each of the five plugin migrations ran `up()` then `down()` against a throwaway PostgreSQL schema on the live server. All five create only their documented table and all five drop it, in reverse order. The real panel tables were confirmed intact before and after. The harness never mutated the panel's own schema.
- The plugin appears as `enabled` / `0.1.0` / `admin` in `php artisan p:plugin:list`, and `p:plugin:install|update|uninstall|disable` are available. A destructive install/uninstall cycle against the user's working panel was deliberately not run; migration reversibility is proven directly instead.

### Filament resource and permissions (live)

- On the real panel, `Role::getPermissionList()` includes the `oauthClient` group with `viewList`, `view`, `create`, `update`, and `delete`; `Role::getModelIcon('oauthClient')` returns `tabler-key`; the resource class loads and exposes list/create/edit pages. Presence is confirmed, not authorization semantics (Phase 6 already exercised restricted-role denial and root-admin bypass).

### MFA and guest middleware (structural, live route table)

- The live router confirms `oauth-provider.authorize`, `oauth-provider.consent`, and `oauth-provider.reauthenticate` all carry the `web` group, `auth:web`, Pelican's `RequireTwoFactorAuthentication` middleware, and a throttle. `oauth-provider.token`, `oauth-provider.jwks`, `oauth-provider.discovery`, and `oauth-provider.userinfo` require neither `auth:web` nor MFA. This proves the middleware wiring, not an interactive MFA challenge or browser login flow, which remain unverified without a browser.

### Real-browser consent flow (Playwright, live Docker panel)

- A Playwright (Chromium 1.65.1, headless) script drove the real Pelican UI at `http://localhost:18080` end to end. The final run passed **25/25 checks** against the fixed build: guest redirected to login with no consent form; real credential sign-in; consent screen naming the client; **Deny** redirects to the callback with `error=access_denied`, preserved `state`, and no code; **Approve** redirects with a code and preserved `state`; the code exchanges at `/oauth/token` (200, `no-store`, Bearer, 3600s) for access/refresh/ID tokens; ID-token `iss`/`aud`/`sub`/`nonce` are correct, lifetime exactly 300s, and no `email_verified: true` is emitted; UserInfo returns the matching `sub` with `no-store`; refresh rotation returns a new refresh token with **no** new ID token; old-refresh reuse is rejected and revokes the family; code replay is rejected; and a real loopback listener on port 9999 received both redirects (`code=` for approve, `error=access_denied` for deny), proving the browser itself followed the redirects.
- **Defect found and fixed by this run**: the consent document's static `Content-Security-Policy: … form-action 'self'` silently blocked **every** post-consent redirect to the client, because browsers enforce `form-action` across the whole redirect chain of a form submission. The earlier 16/16 pass was a false positive: Playwright request events fire even when the browser then blocks the navigation, and no real listener confirmed the redirect landed. The fix appends exactly the validated redirect origin (scheme, host, port; fail-closed parsing) to `form-action`, guarded by a strict host allow-list so directive-terminating characters accepted by `parse_url` and registration cannot escape into the header; it is covered by `ConsentCspFormActionTest` (8 tests, including hostile-host, IPv6, and case-folding cases). An independent review of the fix approved it and identified the unvalidated-host residual that the allow-list closes. Re-verified live: with the fix, both approve and deny redirects land; with `OAUTH_PROVIDER_ALLOW_LOOPBACK_HTTP=false` restored, the authorize request is rejected (400) as designed.
- The rendered consent text was captured verbatim ("Authorize Playwright test client … Only approve this request if you trust the application and recognize the redirect URL. Deny Approve"). The temporary client and all harness files were deleted afterwards; the panel `.env` was restored (`ALLOW_LOOPBACK_HTTP=false`).
- This run required the documented loopback-dev opt-in (`OAUTH_PROVIDER_ALLOW_LOOPBACK_HTTP=true`) because the test redirect is `http://localhost`. A Laravel session race was also isolated during debugging: an in-flight dashboard Livewire request can save a stale session snapshot over the pending consent record, which fail-closes as `invalid_request`; the harness waits for network idle before authorizing. This is standard Laravel session behavior, not a plugin defect (the failure mode is closed, never a bypass).
- Browser evidence closes the prior "browser validation unavailable" limitation for the consent/login/redirect/token path, now including the **deny path** and real redirect delivery. The interactive MFA challenge remains structurally (not interactively) verified.

- An independent review returned **With fixes** (one Medium, two Low). Remediation: the revocation endpoint now authenticates and revokes inside one transaction, so `validateClient()`'s lock is real there and follows the same client→family order as issuance (previously it ran outside any transaction, making the new lock a silent no-op and inverting the order); the lock-order invariant is documented on `ClientRepository::findActiveClient()` and in `ARCHITECTURE.md`; and a regression asserts the revocation client read occurs at transaction level 1. No deadlock is introduced today because the only family-first path (a refresh exchange) never re-takes the client row.

## Known environment limitation

The original development host has PHP 8.2.12. It can run isolated tests and syntax checks, but it cannot execute Pelican, Filament 5, Laravel 13, or full integration tests that require PHP 8.4+. The Phase 2 live checks were run separately in a Pelican Docker container with PHP 8.5.13; do not infer later-phase integration results from the host unit suite.

On Windows/XAMPP installations where OpenSSL reports that its configuration file cannot be found, point the test process at a suitable OpenSSL configuration. The current Git Bash host runs the suite with:

```bash
cd .  # repository root is the plugin folder
OPENSSL_CONF=/dev/null composer test
```

Use the configuration shipped with the local PHP installation when its tests require one. This is a local test-environment workaround only; do not hard-code an OpenSSL configuration path in plugin code or production configuration.
