# Testing Strategy

## Test layers

### 1. Isolated unit tests

Run with PHP 8.2+ and the plugin's Composer development dependencies. These tests cover pure security behavior without booting Pelican:

- Redirect URI registration and exact matching.
- PKCE challenge/verifier validation and S256 verification.
- Scope parsing, supported scopes, and client allowlists.
- Client ID/secret generation, hashing, and verification.
- Encrypted key-file storage and JWKS output.
- JWT and ID-token claim, signature, `kid`, issuer, audience, and expiry tests are planned for Phase 4.

Preferred command:

```bash
cd oauth-provider
composer test
```

### 2. Isolated database and model tests

Run with PHP 8.2+ and the plugin's standalone Illuminate development dependencies. These tests use in-memory SQLite, the real plugin migrations and Eloquent models, and a test-only Pelican user-model fixture. They cover:

- Migration up/down order and exact hash-only credential columns.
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
- Reject unknown `kid`, wrong algorithm, invalid signature, wrong issuer, wrong audience, and expired tokens.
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

Also run PHP syntax checks over all plugin PHP files. The configured PHPStan command currently covers `src/Services`, `src/Contracts`, and `src/Exceptions`; Eloquent models and migrations are verified by runtime database tests and syntax checks instead.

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

## Known environment limitation

The original development host has PHP 8.2.12. It can run isolated tests and syntax checks, but it cannot execute Pelican, Filament 5, Laravel 13, or full integration tests that require PHP 8.4+. The Phase 2 live checks were run separately in a Pelican Docker container with PHP 8.5.13; do not infer later-phase integration results from the host unit suite.

On Windows/XAMPP installations where OpenSSL reports that its configuration file cannot be found, point the test process at the configuration shipped with that PHP installation. For the current development machine, Git Bash uses:

```bash
cd oauth-provider
OPENSSL_CONF="C:/xampp/php/extras/openssl/openssl.cnf" composer test
```

This is a local test-environment workaround only. Do not hard-code an OpenSSL configuration path in plugin code or production configuration.
