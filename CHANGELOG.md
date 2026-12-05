# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project aims to follow [Semantic Versioning](https://semver.org/) once a stable release is published.

## [Unreleased]

### Security

- Signing-key mutual exclusion no longer uses `fopen`/`flock` lock files. `EncryptedKeyStore` now serializes bootstrap, rotation, pruning, JWKS export, and application-key re-encryption through Laravel's cache lock (`Cache::lock`), which spans PHP processes and hosts sharing the cache store (Redis, Memcached, database, DynamoDB, or file). The entire read-decide-write critical section runs under the lock; a store without lock support is rejected with no unlocked fallback. Contention is polled for `OAUTH_PROVIDER_KEY_LOCK_WAIT_SECONDS` (default 10, range 1–60) and the lock expires 30 seconds after that wait, so a crashed holder recovers but a live holder is never overtaken. Lock name is configurable via `OAUTH_PROVIDER_KEY_LOCK`. Encryption at rest, atomic replacement, integrity checks, and rotation behavior are unchanged.
- OIDC `nonce` handling verified as spec-correct and unchanged: authorization requests without a `nonce` are accepted, a supplied `nonce` is persisted and echoed byte-for-byte in the ID token, and it is never fabricated or substituted.

### Fixed

- README and security documentation now describe the implemented behavior instead of planned work: the mandatory-`nonce` claim was removed (`nonce` is optional and echoed exactly), "Planned endpoints" lists the real registered routes, and the obsolete "not yet a production-supported download" status text was replaced.

### Documentation

- `docs/ARCHITECTURE.md` and `docs/TESTING.md` describe the cache-lock requirement for the key store (the configured cache store must support locks).

### Added

- Public open-source repository structure and contribution policies.
- OAuth 2.0/OIDC architecture and security threat model.
- Ordered implementation and verification plan.
- PHPUnit, Pint, Composer audit, and PHP syntax CI checks.
- Dependabot configuration for Composer dependencies and GitHub Actions.
- Locked standalone development dependencies for the plugin.
- Pelican plugin scaffold with manifest, service provider, configuration, and disabled-by-default behavior.
- Redirect URI, PKCE `S256`, scope, and OAuth client-secret security primitives with unit coverage.
- Encrypted signing-key file storage with atomic writes, strict RSA validation, and public-only JWKS export.
- OAuth client, authorization-code, access-token, and refresh-token migrations and Eloquent models with SHA-256 hash-on-write, persisted-hash validation, lifecycle scopes, atomic revocation, case-sensitive MySQL/MariaDB client IDs, relationships, cascades, isolated SQLite coverage, and live Pelican/PostgreSQL/MySQL/MariaDB verification.
- League entity adapters and client/scope/code/access/refresh repositories, request-scoped exchange metadata, secure grants, transactional single-use code redemption, rotating refresh tokens, and durable token-family replay revocation.
- Token-family migration `005` with deterministic family locking, descendant-rotation serialization, orphan-token revocation, and savepoint-compatible credential insertion.
- Stored redirect policy enforcement, exact loopback port matching, explicit loopback HTTP opt-in, and thirty-calendar-day refresh-token lifetimes.
- HTTP authorization, form-encoded consent, token, revocation, UserInfo, discovery, and JWKS endpoints, with strict request bounds, throttling, `no-store` on sensitive responses, and generic error rendering.
- RS256 signing-key lifecycle (bootstrap, rotation, retention, pruning) and JWT access/ID-token issuance with initial-only ID tokens.
- Filament 5 OAuth-client administration with `oauthClient` permissions, policy enforcement, one-time secret display, and transactional secret rotation.
- Maintenance commands `oauth-provider:keys`, `oauth-provider:prune`, `oauth-provider:invalidate-grants`, and `oauth-provider:reencrypt-signing-keys`, plus a daily non-overlapping pruning schedule.
- Installation, upgrade, and operator runbooks (`INSTALL.md`, `SECURITY.md`, `docs/ARCHITECTURE.md`, `docs/RELEASE_CHECKLIST.md`).

### Security

- The consent page's `Content-Security-Policy` now permits exactly the validated redirect origin in `form-action` (fail-closed parsing of scheme/host/port, strict host allow-list). Browsers enforce `form-action` across the post-submission redirect chain, so the previous static `form-action 'self'` silently blocked every approve and deny redirect to the client in real browsers. Found and fixed during real-browser verification; covered by `ConsentCspFormActionTest`.

- Replay of consumed authorization codes or rotated refresh tokens now revokes the complete legitimate family even when League's opaque credential payload has already expired.
- Authorization-code replay preflight now requires client binding, the exact redirect binding, and valid S256 proof, preventing public-client requests with missing or incorrect proof from revoking the legitimate family.
- Authorization requests now reject malformed S256 challenge lengths, characters, and noncanonical base64url padding bits before consent instead of issuing an unredeemable code.
- Code-only replay recovers family identifiers through durable access-token links when a family anchor is missing.
- Failed exchanges roll back new tokens before family revocation is committed in a separate transaction.
- Replay-revocation or logging failures no longer replace the original protocol error; cleanup logs contain only the exception class.
- Token issuance and the revocation endpoint now read the client row under a transaction-held row lock, so a concurrent admin secret rotation cannot commit between client validation and token issuance; row-lock ordering is uniform (client → family → child token) to avoid deadlock with the rotation and replay paths.
- Maintenance commands print only key IDs, timestamps, and deletion counts; credential and key pruning never delete the active signing key, never delete unexpired credentials, and retain revoked-but-unexpired refresh tokens for replay detection.

### Changed

- Signing-key file operations now go through Laravel's `Filesystem` abstraction (`makeDirectory`, `replace`, `delete`) instead of raw syscall functions, satisfying the Hub package scan that rejects `unlink`/`chmod`/`mkdir`/`fwrite`/`rename` in plugin source. Atomicity, restrictive modes, symlink fail-closed checks, and exception mapping are unchanged; each key write is additionally verified with a sha256 read-back. A regression test fails if any banned token reappears in `src/`; released as `v0.2.3` (no behavioral or security changes).
- `plugin.json` now declares the Hub page as `url` and the Hub-served `update_url` so panels can one-click update; released as `v0.2.2` (manifest only, no code changes).
- Repository restructured for Pelican Hub publishing: the plugin now lives at the repository root (`plugin.json`, `src/`, `config/`, `database/`, `resources/`) because the Hub builds the download package from the repository archive and requires the manifest at the root. Development-only files (`docs/`, `tests/`, CI config, changelog, agent instructions, composer files) are excluded from the package via `.gitattributes` `export-ignore`. No runtime code changed; released as `v0.2.1`.

### Planned

- Publish the Pelican Hub package (maintainer action).
- Optional: broaden OIDC discovery metadata to include additional recommended fields.
