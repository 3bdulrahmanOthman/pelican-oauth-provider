# Threat Model

## Assets

- Pelican user accounts and session/MFA integrity.
- OAuth client secrets.
- Authorization codes, access tokens, refresh tokens, and ID tokens.
- Signing private keys.
- User identifiers, usernames, and email addresses.
- Administrator control over OAuth client registrations.

## Attackers and capabilities

- An unauthenticated Internet attacker can call public protocol endpoints.
- A malicious registered client can request excessive scopes or tamper with redirect and token parameters.
- A user can attempt to replay or alter consent state.
- A stolen refresh token can be replayed by another client process.
- A compromised application key or database backup may expose encrypted data or token metadata.
- A careless administrator may register an unsafe redirect URI or expose a one-time secret.

## Abuse cases and controls

| Abuse case | Required controls |
| --- | --- |
| Redirect authorization codes to an attacker URL | Exact registered URI string comparison, including ports; validate stored URI sets; reject fragments, userinfo, unsafe schemes, control characters, and non-loopback HTTP; loopback HTTP requires explicit development opt-in |
| Steal codes with a public-client interception | Mandatory PKCE `S256` with canonical 43-character base64url challenges and RFC 7636 verifiers; short code lifetime; single-use transactional redemption |
| Forge authorization requests | Require `state`; bind consent to client, user, request fingerprint, and expiry |
| Bypass user intent | Explicit consent screen; no automatic approval |
| Bypass MFA | Authorization routes use Pelican web authentication and MFA middleware; avoid `*auth.*` route-name bypass |
| Reuse an authorization code | Hash code identifier; row lock; atomic consume; revoke on replay |
| Reuse a refresh token | Rotation, hashed identifiers, family tracking, atomic reuse detection, family revocation |
| Escalate scopes | Server-side scope registry and client allowlists on authorization and token issuance |
| Impersonate a client | High-entropy client secrets, hash-only storage, constant-time verification, strict client authentication |
| Forge JWT claims | RS256, trusted key selection by `kid`, signature/algorithm/issuer/audience/time validation |
| Keep old tokens valid after rotation | Retain retired public keys until token expiry, then prune safely |
| Exceed the approved refresh lifetime | Set both grant types to a thirty-calendar-day `P30D` interval and test calendar boundaries |
| Replay an already-expired opaque credential | Validate client binding and, for authorization codes, exact redirect binding plus mandatory S256 proof before durable preflight; then preflight consumed/rotated state before League's encrypted-payload expiry check and revoke only the legitimate family |
| Preserve tokens after a failed exchange | One outer transaction with savepoint-compatible credential inserts; roll back every new token on failure |
| Register one unsafe URI among safe URIs | Validate the complete stored array; reject the client when any registration violates policy |
| Read private keys from disk or backup | Encrypt with Laravel `Crypt`; restrictive filesystem permissions; exclude key directory from source and packages |
| Leak secrets through logs or UI | Never log sensitive values; one-time secret display; no secret columns in Filament tables |
| Brute-force token/client credentials | Strict endpoint throttles, high-entropy values, generic errors |
| Run stale consent after account/client changes | Expiry, user/client validation, revocation checks, and request binding |
| Treat unverified email as verified | Never emit `email_verified: true` without a trustworthy Pelican source |
| Deny service with oversized input | Body/query limits, parameter length limits, throttling, bounded token and key retention |
| Leak token responses through caches/proxies | `Cache-Control: no-store` and no shared caching on sensitive responses |
| Exploit dependency vulnerabilities | Lockfile, Composer audit, Dependabot, isolated CI, and security review before release |

## Sensitive-data rules

Never log or expose:

- Client secrets.
- Authorization codes.
- Access, refresh, or ID tokens.
- Full authorization/consent session payloads.
- Private signing keys or decrypted key material.
- Complete UserInfo responses.

Store only:

- SHA-256 hashes of client secrets and bearer-token identifiers.
- Encrypted private keys.
- Minimum protocol metadata required for expiry, revocation, replay protection, and audit.

## Replay and concurrency model

Authorization-code redemption and refresh rotation occur inside one exchange transaction.

1. Authenticate the client. For authorization codes, decrypt the payload and validate client binding, exact redirect binding, and mandatory S256 proof before durable replay preflight; for refresh tokens, validate client binding before preflight. Preflight known consumed or rotated credentials before opaque-payload expiry validation.
2. Lock the code row, or lock the refresh-family anchor and then re-read and lock the refresh-token row.
3. Recheck expiry, client, user, scopes, PKCE, redirect URI, family ownership, and revocation as applicable.
4. Conditionally mark the old credential consumed or rotated, ensuring that only one concurrent exchange wins.
5. Persist the new token set and commit together.

All three credential inserts use nested transactions when necessary, creating savepoints that preserve the outer PostgreSQL transaction when League retries a random identifier collision.

If replay is detected, throw the protocol exception and record pending family/code revocation in request-scoped context. Apply that revocation in a new transaction after the failed exchange has unwound. Resolve and deduplicate affected families, including code-linked families recovered from durable access-token rows when an anchor is missing; sort their UUIDs; and lock every existing anchor before revoking the family and its tokens. Missing anchors fail closed for normal refresh operations but do not prevent revocation of orphaned token rows during replay handling. If cleanup fails, rethrow the original protocol exception and log only the cleanup exception class.

## Residual risks

- A fully compromised Pelican host can decrypt keys and impersonate users.
- A malicious administrator can register a client or change its configuration.
- Browsers or clients can leak tokens after the provider has issued them.
- Pelican currently lacks a trustworthy verified-email state.
- Standards-compliant external clients vary in OIDC validation quality.

These risks require operational controls: least-privilege administrators, protected backups, secure client development, monitored updates, and independent client validation.

## Security verification

Before release:

- [ ] Run abuse-case tests for every row above.
- [ ] Review all routes for correct middleware and response caching.
- [ ] Inspect database schema and logs for sensitive plaintext.
- [ ] Inspect key files and JWKS for private-key leakage.
- [ ] Test concurrency and replay behavior on the supported database.
- [ ] Run dependency audit and secret scanning.
- [ ] Complete an independent review focused on authentication and authorization boundaries.
