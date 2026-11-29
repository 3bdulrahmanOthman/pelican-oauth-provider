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
- `OAuthProviderServiceProvider` registers bindings, permissions, configuration, views, and translations.
- `RouteServiceProvider` explicitly registers plugin routes.
- Public OAuth routes do not use Pelican's global `api` group because it includes `auth:sanctum`.

### Security services

- `RedirectUriValidator`: registration and exact-match policy.
- `PkceValidator`: S256 challenge/verifier validation.
- `ScopeRegistry`: supported scopes and client allowlists.
- `OAuthClientSecret`: generation, hashing, and constant-time verification.
- `JwtKeyService`: encrypted key ring, rotation, JWKS, and pruning.
- `JwtTokenService`: RS256 signing and validation.
- `IdTokenService`: OIDC ID-token claims and lifetimes.

### League integration

- League repositories implement `ClientRepositoryInterface`, `ScopeRepositoryInterface`, `AuthCodeRepositoryInterface`, `AccessTokenRepositoryInterface`, and `RefreshTokenRepositoryInterface`.
- Plugin entities implement League interfaces.
- A custom bearer response adds `id_token` only when the initial code exchange requests `openid` and has a nonce.
- Laravel requests are converted to PSR-7 with parsed form bodies; League responses are converted back to Laravel responses.

### Request-scoped exchange state

`OAuthContext` carries validated metadata from repository checks into access-token persistence:

- Authorization-code identifier.
- Authorization nonce.
- Authentication time.
- Refresh-family identifier.
- Pending family revocation after replay detection.

The context prevents token persistence from relying on request parameters that League no longer exposes after a grant has validated them.

## Authorization flow

1. The external client redirects the user to `/oauth/authorize` with client ID, exact redirect URI, `response_type=code`, `state`, PKCE challenge, and scopes.
2. The plugin validates the request and registered client.
3. Pelican authenticates the browser and enforces configured MFA.
4. The plugin displays a consent screen with client name, redirect URI, and requested scopes.
5. On approval, a short-lived request record is bound to the user, client, request fingerprint, and expiry.
6. League issues an opaque authorization code and redirects to the exact registered URI with `state`.
7. The client exchanges the code at `/oauth/token`, authenticating as a confidential client when applicable and always supplying the PKCE verifier.
8. The plugin atomically consumes the code and issues an access token, rotating refresh token, and optional ID token.

## Token flow

- Access tokens are signed JWTs using RS256.
- Refresh tokens are opaque and rotate on every use.
- A successful refresh revokes the previous access and refresh token.
- Reuse of a revoked refresh token revokes the complete token family.
- Replay revocation is applied after the failed transaction so it is not rolled back.
- Refresh responses do not include a new ID token.

## Route middleware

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

Client and user foreign keys cascade to all plugin-owned credentials; the authorization-code link on access tokens uses `nullOnDelete` so pruning a code does not remove issued tokens. Access and refresh tokens receive distinct refresh-family UUIDs by default, and standalone lifecycle indexes support revocation, consumption, and rotation queries.

Model `usable` scopes evaluate only the credential's own expiry and lifecycle state. Repositories must separately validate the client, user, redirect URI, scopes, and other protocol constraints before accepting a credential.

## Signing-key storage

Key material lives in a protected plugin storage directory outside source control.

Each key file contains:

- A random `kid`.
- An RSA private key encrypted with Laravel `Crypt`.
- Creation time.
- Retirement time when rotated.

An active-key pointer selects the signing key. JWKS contains only public RSA parameters, `kid`, `use=sig`, and `alg=RS256`. Retired keys remain available until unexpired tokens can no longer require them.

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
