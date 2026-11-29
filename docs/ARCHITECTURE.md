# Architecture

## Overview

The plugin is an OAuth 2.0 authorization server and OpenID Connect provider embedded in Pelican Panel. It reuses Pelican's authenticated web session, user model, MFA enforcement, admin panel, and permission system while keeping protocol state and signing material plugin-owned.

The first release supports only:

- `authorization_code`
- `refresh_token`

The first release supports only these scopes:

- `openid`
- `profile`
- `email`

## Trust boundaries

1. **Browser to Pelican:** authorization and consent requests use Pelican's session, CSRF protection, and MFA middleware.
2. **External client to Pelican:** token, revocation, and UserInfo requests are public protocol endpoints and must validate every field independently.
3. **Plugin to database:** only hashes of client secrets and bearer token identifiers are stored.
4. **Plugin to key storage:** private signing keys are encrypted before persistence and exposed only as public JWKS entries.
5. **Pelican to external application:** the external application receives only the claims allowed by granted scopes.

## Components

### Plugin and providers

- `OAuthProviderPlugin` implements Filament's plugin contract.
- `OAuthProviderServiceProvider` currently registers repository/security bindings and configuration; permissions, views, and translations are planned.
- A future `RouteServiceProvider` will explicitly register plugin routes.
- Planned public OAuth routes will not use Pelican's global `api` group because it includes `auth:sanctum`.

### Security services

- `RedirectUriValidator`: registration and exact-match policy.
- `PkceValidator`: S256 challenge/verifier validation.
- `ScopeRegistry`: supported scopes and client allowlists.
- `OAuthClientSecret`: generation, hashing, and constant-time verification.
- `OAuthContext`: request-scoped validated authorization/refresh metadata and pending post-rollback revocations.
- `OAuthTokenExchange`: one outer exchange transaction plus a separate durable replay-revocation transaction after failure.
- `TokenFamilyService`: family ownership checks, issuance anchors, and durable family locks.
- `OAuthReplayRevocationService`: deterministic multi-family locking and revocation of known authorization codes and all affected tokens.

### League integration

- League repositories implement `ClientRepositoryInterface`, `ScopeRepositoryInterface`, `AuthCodeRepositoryInterface`, `AccessTokenRepositoryInterface`, and `RefreshTokenRepositoryInterface`.
- Plugin entities implement League interfaces.
- Secure authorization-code and refresh-token grants preflight durable replay state before League's encrypted-payload expiry checks. Authorization-code redemption first validates confidential-client authentication when applicable, payload/client binding, exact redirect binding, and mandatory S256 proof, so an unauthenticated public-client replay cannot revoke a family without valid proof. Both grants enforce `state`/S256 as applicable and use exact string redirect matching rather than League's loopback-port relaxation.
- Refresh tokens expire after thirty calendar days (`P30D`), not League's default one-month interval.
- `OidcBearerTokenResponse` adds a five-minute ID token only for validated initial authorization-code context containing `openid`. Refresh responses omit it, and sensitive responses use `Cache-Control: no-store`.
- Laravel request/response conversion with parsed form bodies remains Phase 5 work.

### Request-scoped exchange state

`OAuthContext` carries validated metadata from repository checks into access-token persistence:

- Authorization-code identifier.
- Authorization nonce.
- Authentication time.
- Refresh-family identifier.
- Pending family and authorization-code revocation after replay detection.

Stored redirect arrays are validated as a complete set against the same policy used at registration; one unsafe URI makes the client unusable. HTTPS is allowed, while loopback HTTP requires the explicit `oauth-provider.allow_loopback_http` development setting, which defaults to `false`.

The context prevents token persistence from relying on request parameters that League no longer exposes after a grant has validated them.

## Planned authorization flow

1. The external client redirects the user to `/oauth/authorize` with client ID, exact redirect URI, `response_type=code`, `state`, PKCE challenge, and scopes.
2. The plugin validates the request and registered client.
3. Pelican authenticates the browser and enforces configured MFA.
4. The plugin displays a consent screen with client name, redirect URI, and requested scopes.
5. On approval, a short-lived request record is bound to the user, client, request fingerprint, and expiry.
6. League issues an opaque authorization code and redirects to the exact registered URI with `state`.
7. The client exchanges the code at `/oauth/token`, authenticating as a confidential client when applicable and always supplying the PKCE verifier.
8. The plugin atomically consumes the code and issues an access token, rotating refresh token, and optional ID token.

## Token exchange flow

- Phase 4 persists the metadata required for access tokens and issues RS256 JWTs through `JwtTokenService`. Validation checks the key ID, algorithm, signature, issuer, audience, time bounds, required claims, token existence/revocation, client and user binding, family state, and scopes.
- Refresh tokens are opaque and rotate on every use.
- A successful refresh revokes the previous access and refresh token.
- Reuse of a revoked refresh token revokes the complete token family.
- Replay revocation is applied after the failed transaction so it is not rolled back.
- Refresh responses do not include a new ID token.

## Planned route middleware

| Route group | Middleware policy |
| --- | --- |
| Authorization and consent | `web`, `auth:web`, CSRF, Pelican MFA, throttle, security headers |
| Discovery and JWKS | Stateless, throttle, security headers, short public cache |
| Token and revocation | Stateless, strict throttle, security headers, `no-store` |
| UserInfo | Stateless, strict throttle, security headers, `no-store` |
| All plugin routes | Disabled-state guard returning 404 when OAuth is disabled |

Plugin route names must not match `*auth.*`, because Pelican's MFA middleware intentionally bypasses routes with that pattern.

## Data model

### `oauth_provider_clients`

Stores administrator-managed client metadata:

- Stable client identifier.
- Name and description.
- Confidential/public flag.
- SHA-256 client-secret hash.
- Registered redirect URIs.
- Allowed scopes.
- Revocation state and timestamps.

### `oauth_provider_authorization_codes`

Stores hashed code identifiers and metadata needed for single-use enforcement:

- Code hash and client/user references.
- Redirect URI and scopes.
- Expiry and revocation state.
- Consumed timestamp.

League's encrypted authorization-code payload remains authoritative for protocol fields; the database row provides durable replay protection.

### `oauth_provider_access_tokens`

Stores JWT metadata, never the raw token:

- Hashed `jti`.
- Client and user references.
- Scopes.
- Expiry and revocation state.
- Authorization-code and refresh-family links.
- Nonce and authentication time needed for ID-token issuance.

### `oauth_provider_refresh_tokens`

Stores opaque-token metadata, never the raw token:

- Hashed token identifier.
- Client and user references.
- Token-family identifier.
- Expiry and revocation state.
- Rotation timestamps.

Models accept raw credentials only through virtual input attributes that immediately replace them with lowercase SHA-256 digests; save-time validation rejects malformed persisted hash columns, and neither raw inputs nor hashes enter Eloquent serialization. Client IDs use `utf8mb4_bin` on MySQL and MariaDB so case variants remain distinct; other drivers keep their native collation behavior. Revocation uses a conditional update so concurrent or stale instances cannot move the original revocation timestamp.

Client and user foreign keys cascade to all plugin-owned credentials; the authorization-code link on access tokens uses `nullOnDelete` so pruning a code does not remove issued tokens. Tokens issued by separate authorization exchanges receive distinct refresh-family UUIDs by default, while the access and refresh tokens from one exchange intentionally share that exchange's family. Standalone lifecycle indexes support revocation, consumption, and rotation queries.

Model `usable` scopes evaluate only the credential's own expiry and lifecycle state. Repositories must separately validate the client, user, redirect URI, scopes, and other protocol constraints before accepting a credential.

### `oauth_provider_token_families`

Migration `005` adds a durable lock and ownership anchor shared by replay revocation and descendant refresh rotation:

- Unique refresh-family UUID.
- Client and user ownership.
- Optional originating authorization-code link with `nullOnDelete`.
- Family revocation timestamp and lifecycle indexes.

Family anchors are created before access or refresh token persistence. Refresh lookup first reads token metadata without a lock, then locks the family row and re-reads the token under `FOR UPDATE`. Replay revocation resolves code-linked families, deduplicates and sorts their UUIDs, and locks every existing anchor in that order before revoking family, access-token, and refresh-token rows.

A missing anchor fails closed during refresh lookup or issuance. During replay revocation, code-linked families are recovered from both surviving family anchors and durable access-token code links. Missing anchors are skipped as lock targets but their original family IDs remain in the token-update set, so orphaned rows are still revoked and the original protocol error is not masked. Ownership mismatches and revoked anchors are never accepted.

### Credential transaction behavior

`OAuthTokenExchange::run()` wraps code consumption, rotation, and all new token writes in one database transaction. Authorization-code, access-token, and refresh-token inserts each use a nested transaction when already inside the exchange, providing savepoints that let League retry identifier collisions without aborting PostgreSQL's outer transaction.

On exchange failure, pending revocations are applied after the outer transaction unwinds. The revocation service locks all affected family anchors before bulk revocation, so a descendant refresh cannot rotate and commit while its family is being revoked. Conditional consumption and rotation updates ensure that only one concurrent exchange wins. If replay revocation itself fails, the original exchange exception is still rethrown; a best-effort log records only the cleanup exception class, never tokens, request data, SQL, or exception messages.

## Signing-key storage

Key material lives in a protected plugin storage directory outside source control. `EncryptedKeyStore` generates RSA keys, defaults to 3072 bits, encrypts private keys with Laravel `Crypt`, and writes key records and the active pointer atomically. `JwtKeyService` serializes bootstrap, rotation, pruning, and JWKS export with an exclusive lock.

Atomic replacement prevents readers from observing partially written JSON, but it is not a power-loss durability guarantee: PHP buffers are flushed before a same-filesystem rename, while file and directory `fsync` are not currently guaranteed. A host crash or storage failure can therefore lose the latest update. Deployments that require power-loss durability need storage-level guarantees, protected backups, and recovery testing; ambiguous key recovery fails closed.

Each key file contains:

- A random `kid`.
- An RSA private key encrypted with Laravel `Crypt`.
- Creation time.
- Retirement time when rotated.

The active pointer contains only the key ID and update time. Rotation creates and activates a new key before retiring the previous one. If a crash interrupts that sequence and the pointer exists, reconciliation retires every other unretired key as an orphan. If the pointer is missing, exactly one unretired key is recovered; no unretired keys triggers normal bootstrap, while multiple indistinguishable candidates fail closed. Pruning performs the same reconciliation before applying retention. Malformed records or storage failures fail closed.

JWKS contains only public RSA parameters, `kid`, `use=sig`, and `alg=RS256`. Retired keys remain available until the retention window expires; the default is 7200 seconds and the minimum is 3660 seconds, covering the one-hour access-token lifetime plus clock skew. Pruning never removes the active key, and JWKS enumeration shares the pruning lock so concurrent deletion cannot make an export fail midway.

`AccessTokenRepository` selects the active key when constructing each token entity. The entity preserves that first private-key snapshot because League reapplies the authorization server's startup key immediately afterward. A rotation during issuance therefore produces a token whose `kid` and signature both refer to the same retained key snapshot. Access-token validation also requires the token's refresh family to belong to the same client and user recorded on the token.

## Error handling

- OAuth protocol errors use standard `error` values.
- Public descriptions are generic and do not expose dependency messages, SQL, paths, or stack traces.
- `invalid_client` responses follow token-endpoint authentication expectations.
- Redirect errors are only sent to a redirect URI already validated against the registered client.
- Unexpected exceptions are logged without request bodies, tokens, secrets, or key material.

## Explicit non-goals

- Dynamic client registration.
- Implicit, password, client-credentials, or device grants.
- Automatic account creation or email linking.
- Custom scopes controlled by OAuth clients.
- Multi-tenant issuer selection in the first release.
- Replacing Pelican's API keys or Sanctum tokens.
