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
cd oauth-provider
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

### 4. Pelican integration tests

Require a real Pelican development installation running PHP 8.4 or 8.5. Pelican deliberately skips plugin loading in its default unit-test mode, so plugin integration requires explicit bootstrap or an installed development panel.

Verify:

- Plugin install, update, disable, and uninstall lifecycle.
- Migration discovery and ordering.
- Filament resource registration.
- Custom permissions and policy enforcement.
- Guest redirect to Pelican login.
- CSRF and MFA enforcement.
- Disabled-state 404 behavior.
- Public routes not inheriting `auth:sanctum`.
- Session binding and consent expiry.
- Commands and scheduled pruning.

### 5. End-to-end protocol tests

Use an independent OAuth/OIDC client, not only internal helpers:

- Discover issuer endpoints.
- Fetch JWKS and cache keys by `kid`.
- Perform authorization-code exchange with PKCE.
- Validate ID-token signature and claims, including nonce.
- Call UserInfo with allowed scopes.
- Rotate refresh tokens.
- Detect refresh replay and revoke the family.
- Revoke access and refresh tokens.
- Verify token responses are not cacheable.

## Required security test cases

### Redirect validation

- Accept exact HTTPS registrations.
- Reject userinfo, fragments, control characters, backslashes, malformed URLs, and non-loopback HTTP.
- Accept explicit loopback HTTP development URIs.
- Reject path, host, scheme, port, and query mismatches at authorization time.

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
cd oauth-provider
composer test
composer lint
composer analyse
composer validate --strict
composer audit --locked
```

Also run PHP syntax checks over all plugin PHP files. The configured PHPStan command covers `src/Entities`, `src/Repositories`, `src/Grant`, `src/Providers`, `src/Services`, `src/Contracts`, and `src/Exceptions`; Eloquent models and migrations are verified by runtime database tests and syntax checks instead.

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

## Known environment limitation

The original development host has PHP 8.2.12. It can run isolated tests and syntax checks, but it cannot execute Pelican, Filament 5, Laravel 13, or full integration tests that require PHP 8.4+. The Phase 2 live checks were run separately in a Pelican Docker container with PHP 8.5.13; do not infer later-phase integration results from the host unit suite.

On Windows/XAMPP installations where OpenSSL reports that its configuration file cannot be found, point the test process at a suitable OpenSSL configuration. The current Git Bash host runs the suite with:

```bash
cd oauth-provider
OPENSSL_CONF=/dev/null composer test
```

Use the configuration shipped with the local PHP installation when its tests require one. This is a local test-environment workaround only; do not hard-code an OpenSSL configuration path in plugin code or production configuration.
