# Pelican OAuth Provider

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![PHP](https://img.shields.io/badge/PHP-8.4%2B-777BB4.svg)](https://www.php.net/)
[![Pelican Panel](https://img.shields.io/badge/Pelican-1.0.0--rc.4%2B-5B47E0.svg)](https://github.com/pelican/panel)
[![Status](https://img.shields.io/badge/status-beta-orange.svg)](#project-status)

A security-focused, open-source Pelican Panel plugin that turns a Pelican installation into an OAuth 2.0 authorization server and OpenID Connect (OIDC) identity provider, so another application can sign users in through Pelican without being given unrestricted access to the Pelican API.

<div align="center">
  <img src="docs/assets/oauth-provider-hero.png" alt="Pelican OAuth Provider concept illustration" width="100%">
  <p><em>Concept illustration; not a screenshot of the plugin.</em></p>
</div>

## Project status

The latest tagged release is pre-1.0 and labelled **BETA**. All implementation phases have passed unit, static-analysis, live-Pelican (PostgreSQL, MySQL, MariaDB), independent OAuth/OIDC client, real-browser, and full install/update/disable/uninstall lifecycle verification. It does not yet have a production track record, so pin a known version and test your client integration before relying on it. Per-phase status is in [`docs/IMPLEMENTATION_PLAN.md`](docs/IMPLEMENTATION_PLAN.md) and the verification record is in [`docs/TESTING.md`](docs/TESTING.md). Installation is in [`INSTALL.md`](INSTALL.md).

## What it does

Administrators register OAuth clients in the panel and choose exact redirect URIs. A registered application then sends the user's browser to Pelican to approve access; Pelican enforces login and MFA, shows a consent screen, and hands the client an authorization code. The client exchanges that code at the token endpoint for a rotating refresh token, a signed JWT access token, and — when the `openid` scope is requested — an ID token. The client can then call the UserInfo endpoint to read the claims its scopes allow.

## OAuth 2.0 and OIDC features

- **Grants:** `authorization_code` and `refresh_token` only. Implicit, password, client-credentials, and device grants are deliberately not offered.
- **PKCE:** `S256` is required for every client, public and confidential.
- **Scopes:** `openid`, `profile`, `email`. `email_verified` is never asserted for a Pelican address.
- **Tokens:** RS256 JWT access tokens (1 hour) and RS256 ID tokens (5 minutes, authorization-code responses only). Refresh responses do not issue a new ID token.
- **Refresh rotation:** refresh tokens last 30 calendar days, rotate on each use, and reuse of a rotated token revokes its whole token family.
- **Authorization codes:** single-use, 60-second lifetime.
- **`sub`:** the immutable Pelican `User::$uuid`.
- **`nonce`:** optional. If a client supplies one it is stored and echoed byte-for-byte in the ID token; it is never fabricated.
- **OIDC discovery and JWKS:** `/.well-known/openid-configuration` and public-only JWKS export.

## Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| `GET`, `POST` | `/oauth/authorize` | Start authorization |
| `POST` | `/oauth/reauthenticate` | Confirm reauthentication (`prompt=login`, `max_age`) |
| `POST` | `/oauth/consent` | Confirm or deny user consent |
| `POST` | `/oauth/token` | Exchange codes or refresh tokens |
| `POST` | `/oauth/revoke` | Revoke tokens |
| `GET`, `POST` | `/oauth/userinfo` | Return claims allowed by the token scopes |
| `GET` | `/.well-known/openid-configuration` | OIDC discovery |
| `GET` | `/oauth/jwks` | Public signing keys |

Public OAuth routes are registered on their own middleware stack (security headers, provider-enabled guard, throttling, and `web`/`auth:web`/CSRF/Pelican MFA where appropriate) rather than inside Pelican's `auth:sanctum` API group.

## Client management

OAuth clients are managed only by administrators through a Filament resource (`admin/oauth-clients`). Each client has an immutable, one-time-displayed secret stored only as a hash, exact redirect URIs, allowed scopes, and a revoked state. Secrets can be rotated transactionally, which revokes the client's existing codes and tokens. There is no dynamic client registration, and accounts are never created or linked automatically from an OAuth email claim.

Screenshots below are from the running plugin on a local Pelican `1.0.0-rc.4` panel:

<table>
  <tr>
    <td width="50%" align="center"><img src="docs/assets/01-oauth-clients-list-empty.png" alt="Empty OAuth Clients list before registering any client"><br><sub>OAuth Clients resource</sub></td>
    <td width="50%" align="center"><img src="docs/assets/02-oauth-clients-create-form.png" alt="Create OAuth Client form with name, redirect URIs, scopes and confidentiality toggle"><br><sub>Create client form</sub></td>
  </tr>
  <tr>
    <td width="50%" align="center"><img src="docs/assets/03-oauth-clients-create-filled.png" alt="Create OAuth Client form populated with a name, redirect URI and selected scopes"><br><sub>Filled create form</sub></td>
    <td width="50%" align="center"><img src="docs/assets/05-oauth-clients-list-populated.png" alt="OAuth Clients list with a registered client"><br><sub>Registered clients</sub></td>
  </tr>
</table>

## Sign-in flow

An external application adds a "Sign in with Pelican" button to its own login page. Clicking it sends the browser to Pelican's `/oauth/authorize` endpoint with a PKCE `S256` challenge and `state`; an already-authenticated user lands directly on the consent screen, which is styled to match the panel and follows the system light/dark preference.

<table>
  <tr>
    <td width="50%" align="center"><img src="docs/assets/06-demo-login-page.png" alt="Example application login page with a Sign in with Pelican button"><br><sub>Client login page (example app)</sub></td>
    <td width="50%" align="center"><img src="docs/assets/07-after-click-pelican.png" alt="Pelican consent screen after clicking Sign in with Pelican, listing application, redirect URI, and requested scopes"><br><sub>Pelican consent screen (after click)</sub></td>
  </tr>
  <tr>
    <td width="50%" align="center"><img src="docs/assets/08-consent-dark.png" alt="The same Pelican consent screen in dark mode"><br><sub>Consent screen, dark mode</sub></td>
    <td width="50%" align="center"><sub>Approve issues an authorization code and preserves the client's <code>state</code>; Deny returns <code>error=access_denied</code>.</sub></td>
  </tr>
</table>

Both screenshots are from the running plugin on a local Pelican `1.0.0-rc.4` panel; the left page is an illustrative client, not part of the plugin. The consent and reauthentication pages are server-rendered, dependency-free documents served under a strict Content-Security-Policy with a single same-origin stylesheet.

## PKCE and token security

- PKCE `S256` proof, `state`, and an explicit consent decision are required for every authorization.
- Redirect URIs are compared exactly — scheme, host, port, path — with query strings honored; fragments, userinfo, and unsafe schemes are rejected.
- HTTPS is required except explicitly registered loopback development URIs, and loopback HTTP additionally needs `OAUTH_PROVIDER_ALLOW_LOOPBACK_HTTP=true`.
- Client secrets, authorization-code IDs, refresh-token IDs, and token `jti` values are stored hashed; secrets and PKCE proofs are compared in constant time.
- Token, revocation, UserInfo, and authorization responses send `Cache-Control: no-store`; errors are generic protocol errors with no stack traces or internals.

## Signing-key encryption and rotation

- RSA signing keys are generated on first use (3072-bit default) and private keys are encrypted at rest with Laravel `Crypt`.
- Key records and the active pointer are written atomically, and JWKS serves only public parameters.
- Keys rotate with `kid` support; retired keys stay in JWKS for the retention window (default 7200 seconds) before pruning.
- All key changes (bootstrap, rotation, pruning, JWKS export, application-key re-encryption) run under a Laravel cache lock (`Cache::lock`), so exclusion spans PHP processes and hosts sharing the cache store. The store must support locks (`redis`, `memcached`, `database`, `dynamodb`, or `file`); without lock support the plugin fails closed. See [`INSTALL.md`](INSTALL.md) for the lock settings.
- `APP_PREVIOUS_KEYS` provides decryption continuity during a Laravel application-key rotation; see [`SECURITY.md`](SECURITY.md) for the operator procedure.

## Commands and schedule

| Command | Purpose |
| --- | --- |
| `php artisan oauth-provider:keys` | Show, generate, or rotate signing keys (prints IDs only, never key material). |
| `php artisan oauth-provider:prune` | Delete expired credentials and retired keys past retention (scheduled daily). |
| `php artisan oauth-provider:invalidate-grants` | Revoke outstanding codes and tokens while the provider is disabled. |
| `php artisan oauth-provider:reencrypt-signing-keys` | Re-encrypt private keys under the current `APP_KEY` while the provider is disabled. |

## Pelican compatibility

- Pelican Panel `^1.0.0-rc.4`, plugin API version `1` (admin panel only).
- Laravel `13`, Filament `5`, PHP `8.4+` on the panel host.
- Supports PostgreSQL 16, MySQL 8.4, and MariaDB 11.4 databases.
- Uses [`league/oauth2-server`](https://github.com/thephpleague/oauth2-server) `^9.5`, [`lcobucci/jwt`](https://github.com/lcobucci/jwt) `^5.6`, and `nyholm/psr7` `^1.8`.

## Repository layout

```text
.
├── .github/                  CI, issue forms, PR template, Dependabot
├── docs/
│   ├── IMPLEMENTATION_PLAN.md Ordered work and completion criteria
│   ├── ARCHITECTURE.md        Components and data flow
│   ├── THREAT_MODEL.md        Assets, boundaries, abuse cases, controls
│   └── TESTING.md             Local and Pelican integration testing
├── config/                   Plugin configuration (repository root)
├── database/migrations/      Plugin migrations
├── resources/views/          Server-rendered consent and reauthentication pages
├── src/                      Plugin source (PanelAuth\OAuthProvider)
├── tests/                    Host unit suite
├── plugin.json               Pelican plugin manifest (Hub release form)
├── composer.json             Development dependencies (not shipped)
├── AGENTS.md                 Durable instructions for coding agents
├── CONTRIBUTING.md
├── CODE_OF_CONDUCT.md
├── SECURITY.md
└── LICENSE
```

The plugin files live at the repository root because the Pelican Hub builds its downloadable package from the repository archive and requires `plugin.json` at the root. Development-only files (docs, tests, CI, this README) are excluded from the package by `.gitattributes` `export-ignore` rules, and the Hub names the zip root folder after the plugin id.

## Local development

A local PHP 8.2 installation can run syntax checks and isolated unit tests, but Pelican itself requires PHP 8.4 or 8.5.

```bash
cd .  # repository root is the plugin folder
composer install --no-interaction --no-scripts --no-plugins
composer test
composer analyse
composer lint
```

## Documentation

- [Installation and upgrade](INSTALL.md)
- [Implementation plan](docs/IMPLEMENTATION_PLAN.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Testing strategy](docs/TESTING.md)
- [Contributing](CONTRIBUTING.md)
- [Security policy](SECURITY.md)
- [Pelican plugin documentation](https://pelican.dev/docs/panel/advanced/plugins/)
- [OAuth 2.0 RFC 6749](https://www.rfc-editor.org/rfc/rfc6749)
- [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html)

## License

Released under the [MIT License](LICENSE).
