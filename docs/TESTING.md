# Testing Strategy

## Test layers

### 1. Isolated unit tests

Run with PHP 8.2+ and the plugin's Composer development dependencies. These tests cover pure security behavior without booting Pelican:

- Redirect URI registration and exact matching.
- PKCE challenge/verifier validation and S256 verification.
- Scope parsing, supported scopes, and client allowlists.
- Client ID/secret generation, hashing, and verification.
- Encrypted key-file storage and JWKS output.
- JWT and ID-token claims, signatures, `kid`, issuer, audience, and expiry.

Preferred command:

```bash
cd oauth-provider
composer test
```

### 2. Repository integration tests

Run against the database engine used by the target Pelican installation. These tests cover:

- Migrations and rollbacks.
- Client secret hash persistence.
- Authorization-code single-use redemption.
- Concurrent code exchange.
- Refresh-token rotation.
- Refresh-family reuse detection and revocation.
- Expiry and pruning queries.
- Cascade behavior for deleted clients and users.

### 3. Pelican integration tests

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

### 4. End-to-end protocol tests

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
composer audit
```

Where configured, also run static analysis. Run PHP syntax checks over all plugin PHP files.

Before release, record separately:

- Unit test result.
- Repository integration result.
- Pelican integration result.
- Independent protocol-client result.
- Dependency audit result.
- Security review findings and remediation.

## Known environment limitation

The original development machine has PHP 8.2.12. It can run isolated tests and syntax checks, but it cannot execute Pelican, Filament 5, Laravel 13, or full integration tests that require PHP 8.4+. Do not report those checks as passed without running them in a compatible environment.

On Windows/XAMPP installations where OpenSSL reports that its configuration file cannot be found, point the test process at the configuration shipped with that PHP installation. For the current development machine, Git Bash uses:

```bash
cd oauth-provider
OPENSSL_CONF="C:/xampp/php/extras/openssl/openssl.cnf" composer test
```

This is a local test-environment workaround only. Do not hard-code an OpenSSL configuration path in plugin code or production configuration.
