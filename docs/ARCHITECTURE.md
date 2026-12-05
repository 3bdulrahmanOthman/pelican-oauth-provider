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
- `OAuthProviderServiceProvider` registers League/security bindings, the consent view namespace, disabled-only maintenance commands, the `OAuthClientPolicy`, Pelican `oauthClient` role permissions/icon, and the client administration service.
- `RouteServiceProvider` explicitly registers plugin routes.
- Public OAuth routes do not use Pelican's global `api` group because it includes `auth:sanctum`.

### Security services

- `RedirectUriValidator`: registration and exact-match policy.
- `PkceValidator`: S256 challenge/verifier validation.
- `ScopeRegistry`: supported scopes and client allowlists.
- `OAuthClientSecret`: generation, hashing, and constant-time verification.
- `OAuthContext`: request-scoped validated authorization/refresh metadata and pending post-rollback revocations.
- `OAuthTokenExchange`: one outer exchange transaction plus a separate durable replay-revocation transaction after failure.
- `TokenFamilyService`: family ownership checks, issuance anchors, and durable family locks.
- `OAuthReplayRevocationService`: deterministic multi-family locking and revocation of known authorization codes and all affected tokens.

### Client administration

- `OAuthClientAdministration` is the single server-side entry point for creating, updating, and rotating clients. It validates names, descriptions, the complete redirect-URI set, and scopes before any write, and it is bound in the container with the same `oauth-provider.allow_loopback_http` policy as the League client repository.
- `OAuthClientPolicy` maps `viewAny`, `view`, `create`, `update`, `delete`, `deleteAny`, and `rotateSecret` to Pelican's space-separated role permissions (`viewList oauthClient`, `view oauthClient`, `create oauthClient`, `update oauthClient`, `delete oauthClient`). `rotateSecret` requires the update permission. Pelican's root-administrator `Gate::before` bypass continues to apply.
- The provider registers the permissions and the `tabler-key` model icon through `Role::registerCustomDefaultPermissions('oauthClient')` and `Role::registerCustomModelIcon('oauthClient', 'tabler-key')`; no Pelican core file is modified.
- The Filament admin resource (`admin/oauth-clients`) exposes list, create, and edit pages. The form edits name, description, redirect URIs, and scopes; the `confidential` flag is immutable after creation (disabled and not dehydrated on edit). Tables and forms never contain a secret field or column.
- Plaintext client secrets exist only in the return value of `create()` and `rotateSecret()`. The create page and rotation action show the value once in a persistent warning notification. The secret is never written to the client record, never logged, and never re-rendered by a form or table. Filament delivers the notification through its server-side mailbox: the serialized notification transits the configured cache store under a session-scoped key until the next request renders and consumes it, and a persistent notification remains in the administrator's browser DOM until dismissed. Operators should use hardened cache/session drivers and copy-then-dismiss the secret promptly.
- Rotating a confidential client's secret is transactional: it locks the client row, replaces the secret hash, and revokes the token families, access tokens, refresh tokens, and unrevoked authorization codes belonging to that client through `OAuthReplayRevocationService`. Other clients are unaffected. Public or revoked clients cannot rotate. Token issuance now closes the rotation window: the whole exchange runs in one transaction, and `ClientRepository::validateClient()` reads the client row with `lockForUpdate()` on that path, so the row stays locked from validation until the newly issued tokens commit. A concurrent rotation locks the same row, so it either commits first (and the exchange then validates against the new secret and fails) or waits until the exchange commits. A secret that was valid at validation time therefore cannot be used to finish issuance after rotation commits. The authorization read path deliberately does not lock. The revocation endpoint authenticates and revokes inside one transaction for the same reason, so its client lock is real and follows the same order.
- Row-lock ordering is uniform across all multi-lock paths — issuance, secret rotation, and revocation acquire the client row first, then the token family, then child token rows (families within one revocation are additionally sorted). The rotation path additionally X-locks the authorization-code row before its family row (client→code→family→children); the code row is never taken after its family on any path, so it adds no cycle. Keeping one ascending order is what prevents the rotation path from deadlocking against a refresh exchange (which holds the family and never re-takes the client row). Any future path that locks a family and then a client row would establish the inverse order and must be avoided.

### League integration

- League repositories implement `ClientRepositoryInterface`, `ScopeRepositoryInterface`, `AuthCodeRepositoryInterface`, `AccessTokenRepositoryInterface`, and `RefreshTokenRepositoryInterface`.
- Plugin entities implement League interfaces.
- Secure authorization-code and refresh-token grants preflight durable replay state before League's encrypted-payload expiry checks. Authorization-code redemption first validates confidential-client authentication when applicable, payload/client binding, exact redirect binding, and mandatory S256 proof, so an unauthenticated public-client replay cannot revoke a family without valid proof. Both grants enforce `state`/S256 as applicable and use exact string redirect matching rather than League's loopback-port relaxation.
- Refresh tokens expire after thirty calendar days (`P30D`), not League's default one-month interval.
- `OidcBearerTokenResponse` adds a five-minute ID token only for validated initial authorization-code context containing `openid`. Refresh responses omit it, and sensitive responses use `Cache-Control: no-store`.
- Laravel converts strict form-encoded token and revocation requests into PSR-7 messages for League; public OAuth routes do not inherit Pelican's authenticated `api` middleware group.

### Request-scoped exchange state

`OAuthContext` carries validated metadata from repository checks into access-token persistence:

- Authorization-code identifier.
- Authorization nonce.
- Trusted web-login authentication time, when one was recorded for the authenticated Pelican user.
- Refresh-family identifier.
- Pending family and authorization-code revocation after replay detection.

`OAuthAuthenticationTime` records the current Pelican web-login timestamp from Laravel's `Login` event and binds it to the authenticated user in the session. It is cleared on logout and current-device logout. Authorization uses this value for `max_age` and the initial ID token's `auth_time`; it never infers authentication time from session activity, consent creation, user updates, or passkey use. `prompt=login` and `max_age=0` require reauthentication, while nonzero `max_age` rejects stale or missing timestamps. A valid `id_token_hint` must match the client and, when a user is already authenticated, that user's immutable UUID; it never replaces the authenticated identity. The authorization route recovers the raw nonce from the original query string because Laravel trims query parameters in global middleware; validation and ID-token issuance preserve the exact client value.

Stored redirect arrays are validated as a complete set against the same policy used at registration; one unsafe URI makes the client unusable. HTTPS is allowed, while loopback HTTP requires the explicit `oauth-provider.allow_loopback_http` development setting, which defaults to `false`.

The context prevents token persistence from relying on request parameters that League no longer exposes after a grant has validated them.

## Authorization flow

1. The external client redirects the user to `/oauth/authorize` with client ID, exact redirect URI, `response_type=code`, `state`, PKCE challenge, and scopes. GET and form-encoded POST are supported; POST requests require an `Origin` exactly matching the validated redirect URI origin and reject query/form mixing.
2. The plugin validates the request and registered client. Authorization errors redirect only when League has already validated the client redirect URI; the original `state` is retained and only a generic error code is returned. Errors before redirect validation remain direct generic JSON responses.
3. Pelican authenticates the browser and enforces configured MFA. `prompt=none` returns `login_required` or `consent_required` without rendering UI. When login or reauthentication is required, the plugin stores a bounded, expiring, fingerprinted resume record in the session and redirects to Pelican login with only a random one-time resume handle. An authenticated GET that requires reauthentication first renders a confirmation page; only its CSRF-protected POST logs out the current device. Authorization POST may log out directly only after strict Origin validation. The login URL contains no client ID, state, nonce, PKCE value, or other OAuth form data. After login, the handle restores the original request; a resumed POST becomes an opaque GET after its Origin was already validated.
4. The plugin displays a consent screen with client name, redirect URI, and requested scopes.
5. On approval, a short-lived request record is bound to the user, client, request fingerprint, trusted authentication time, and expiry.
6. League issues an opaque authorization code and redirects to the exact registered URI with `state`.
7. The client exchanges the code at `/oauth/token`, authenticating as a confidential client when applicable and always supplying the PKCE verifier.
8. The plugin atomically consumes the code and issues an access token, rotating refresh token, and optional ID token. The initial ID token includes `auth_time` only when a trusted web-login timestamp was recorded.

`claims`, Request Objects (`request`), and `request_uri` are uniformly rejected, and discovery advertises them as unsupported. Authorization resumes are bounded to ten pending records per session, expire with the consent lifetime, are fingerprinted, optionally user-bound, and are consumed through an atomic cache marker. Guest resume records intentionally have no user binding; authenticated reauthentication records are bound to the immutable Pelican user UUID.

## Token exchange flow

- Phase 4 persists the metadata required for access tokens and issues RS256 JWTs through `JwtTokenService`. Validation checks the key ID, algorithm, signature, issuer, audience, time bounds, required claims, token existence/revocation, client and user binding, family state, and scopes.
- Refresh tokens are opaque and rotate on every use.
- A successful refresh revokes the previous access and refresh token.
- Reuse of a revoked refresh token revokes the complete token family.
- Replay revocation is applied after the failed transaction so it is not rolled back.
- Refresh responses do not include a new ID token.
- RFC 7009 revocation returns empty HTTP 200 for valid, unknown, unusable, already-revoked, and cross-client tokens. A cross-client presentation is ignored without disclosing token ownership or changing any token or family state.

## Route middleware

| Route group | Middleware policy |
| --- | --- |
| Authorization and consent | `web`, `auth:web`, CSRF, Pelican MFA, throttle, security headers; authorization recovers the exact raw nonce before validation, validates POST `Origin`, and uses opaque one-time resume handles for login/reauthentication; reauthentication confirmation is a separate CSRF-protected POST |
| Discovery and JWKS | Stateless, throttle, security headers, short public cache |
| Token and revocation | Stateless, strict throttle, security headers, `no-store`, form-body credentials only |
| UserInfo | Stateless, strict throttle, security headers, `no-store`, empty-body policy |
| All plugin routes | Disabled-state guard returning 404 when OAuth is disabled; enabled routes enforce early request bounds |

Cache prevention wraps the disabled-state guard for every sensitive route, so authorization, consent, token, revocation, UserInfo, and their error responses remain `no-store` even when the provider is disabled. Discovery and JWKS remain publicly cacheable.

The issuer's first path segment cannot be Pelican's `remote` or `daemon` prefix, including case and percent-encoded variants. Pelican rc.4 exempts those prefixes from CSRF verification, so allowing them would place consent beneath a CSRF exclusion. Reserved names remain valid below a non-reserved issuer root, such as `/identity/remote`.

Before route throttling and protocol processing, enabled plugin routes reject raw query strings larger than 65,536 bytes (64 KiB), declared or actual bodies larger than 32,768 bytes (32 KiB), non-numeric or oversized `Content-Length`, or more than 32 combined raw query and supported form parameters. Bounds use the original `QUERY_STRING`, raw request content, and parsed form counts rather than Laravel's transformed query bag. UserInfo rejects GET bodies and all POST content, parsed form input, and uploads while allowing an empty POST. Bound failures return generic `invalid_request` JSON with `Cache-Control: no-store, private`. PHP and web-server request-line, body-size, upload, and input-variable limits remain defense in depth.

Pending authorization consent records are capped at ten per session after malformed and expired records are pruned. An eleventh request receives generic `invalid_request` without evicting existing records; consuming or expiring a record restores capacity.

Plugin route names must not match `*auth.*`, because Pelican's MFA middleware intentionally bypasses routes with that pattern. When OAuth is disabled at boot, guarded routes register at the root without constructing or validating `Issuer`, so malformed issuer configuration cannot prevent the panel from booting. Enabling OAuth requires a valid issuer and refreshed application/route configuration.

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

Trusted web-login authentication time is persisted on the authorization code and carried into initial ID-token issuance through request-scoped `OAuthContext`; access-token rows do not duplicate it.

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

Mutual exclusion uses Laravel's cache lock (`Cache::lock`), so it spans PHP processes and hosts that share the configured cache store. The store must be a lock provider — Redis, Memcached, database, DynamoDB, or the file store — and a store without lock support is rejected at runtime; there is no unlocked fallback. The full critical section (read-decide-write of key records and the active pointer) runs while the lock is held. Contention is polled for at most `OAUTH_PROVIDER_KEY_LOCK_WAIT_SECONDS` (default 10, range 1–60), and the lock expires 30 seconds after that wait, so a crashed holder is recovered while a live holder is never overtaken. The lock name is configurable via `OAUTH_PROVIDER_KEY_LOCK`.

Atomic replacement prevents readers from observing partially written JSON, but it is not a power-loss durability guarantee: PHP buffers are flushed before a same-filesystem rename, while file and directory `fsync` are not currently guaranteed. A host crash or storage failure can therefore lose the latest update. Deployments that require power-loss durability need storage-level guarantees, protected backups, and recovery testing; ambiguous key recovery fails closed.

Each key file contains:

- A random `kid`.
- An RSA private key encrypted with Laravel `Crypt`.
- Creation time.
- Retirement time when rotated.

The active pointer contains only the key ID and update time. Rotation creates and activates a new key before retiring the previous one. If a crash interrupts that sequence and the pointer exists, reconciliation retires every other unretired key as an orphan. If the pointer is missing, exactly one unretired key is recovered; no unretired keys triggers normal bootstrap, while multiple indistinguishable candidates fail closed. Pruning performs the same reconciliation before applying retention. Malformed records or storage failures fail closed.

JWKS contains only public RSA parameters, `kid`, `use=sig`, and `alg=RS256`. Retired keys remain available until the retention window expires; the default is 7200 seconds and the minimum is 3660 seconds, covering the one-hour access-token lifetime plus clock skew. Pruning never removes the active key, and JWKS enumeration shares the pruning lock so concurrent deletion cannot make an export fail midway.

`AccessTokenRepository` selects the active key when constructing each token entity. The entity preserves that first private-key snapshot because League reapplies the authorization server's startup key immediately afterward. A rotation during issuance therefore produces a token whose `kid` and signature both refer to the same retained key snapshot. Access-token validation also requires the token's refresh family to belong to the same client and user recorded on the token.

### Application-key rotation

Laravel `APP_PREVIOUS_KEYS` provides decryption continuity for plugin signing-key records and other supported Pelican encrypted data during an application-key transition. Laravel encrypts new values only with the current `APP_KEY`. `oauth-provider:reencrypt-signing-keys` runs only while the provider is disabled, takes the key-store lock, validates every private/public RSA pair, and atomically rewrites each private-key field under the current application key. Public JWKs, key IDs, timestamps, and the active pointer do not change. A partial failure is retryable while previous keys remain configured.

League's opaque authorization-code and refresh-token payload key is derived directly from the current `APP_KEY` using HKDF-SHA256 and the domain `pelican-oauth-provider/league-payload-key/v1`. It has no previous-key fallback: changing `APP_KEY` intentionally invalidates those payloads. Before rotation, the disabled-only `oauth-provider:invalidate-grants` command transactionally revokes outstanding authorization codes, access tokens, refresh tokens, and token families without revoking administrator-managed client registrations. Existing JWT signatures remain tied to retained RSA keys, but database revocation and expiry still determine usability.

Application-key rotation requires a maintenance window, protected database/key-directory backups, process restarts, previous-key configuration, signing-key re-encryption, fresh-flow verification, and eventual retirement of the old key after unrelated Pelican encrypted data has transitioned. The full operator procedure is in `SECURITY.md`.

### Maintenance commands and scheduling

Four artisan commands cover routine operations. `oauth-provider:keys` prints only key IDs, creation/retirement timestamps, and the active marker; `--generate` idempotently bootstraps an active key, and `--rotate` activates a new key while retiring the previous one for the retention window. The two flags are mutually exclusive. `oauth-provider:prune` delegates to `CredentialPruner`, which deletes expired credential rows and retired signing keys. `oauth-provider:invalidate-grants` and `oauth-provider:reencrypt-signing-keys` remain disabled-only maintenance commands. No command prints private keys, encrypted key blobs, client secrets, or token material; failures produce generic messages without paths or stack traces.

`CredentialPruner` applies one grace window (`oauth-provider.pruning.grace_seconds`, default 86400, validated as a non-negative integer) after expiry before deleting authorization codes, access tokens, and refresh tokens. Revoked-but-unexpired rows are kept, so refresh-token reuse detection still sees the stored row and can revoke the family. Deletes run in bounded chunks inside one transaction; a chunk that matches rows but deletes none fails closed instead of looping. Primary keys are normalized from either native integers or numeric strings so PostgreSQL and SQLite/MySQL behave identically. Token families are deleted only when no access or refresh token references them and their last update is older than the grace window. Signing-key pruning then runs through `JwtKeyService` under the key-store lock with its own retention window; the active key is never deleted. Credential deletion and key pruning are separate failure domains: the command prints committed credential counts before attempting key pruning, and a later key-store failure exits non-zero with a generic message while leaving the already-committed credential deletes in place. Every step is idempotent, so a retry is safe.

The service provider registers `oauth-provider:prune` on the Laravel scheduler as a daily task with `withoutOverlapping()`, so a slow run cannot overlap the next scheduled run (cache-backed mutex, 24-hour default expiry). Manual concurrent runs remain safe: credential deletes are idempotent and key pruning is serialized by the exclusive key-store lock. The scheduler must be running on the panel host (`schedule:run` cron); `schedule:list` shows the registered task. Operator procedures are in `SECURITY.md`.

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
