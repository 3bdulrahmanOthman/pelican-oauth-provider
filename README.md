# Pelican OAuth Provider

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![PHP](https://img.shields.io/badge/PHP-8.4%2B-777BB4.svg)](https://www.php.net/)
[![Pelican Panel](https://img.shields.io/badge/Pelican-1.0.0--rc.4%2B-5B47E0.svg)](https://github.com/pelican/panel)
[![Status](https://img.shields.io/badge/status-in%20development-orange.svg)](#project-status)

A security-focused, open-source Pelican Panel plugin that turns a Pelican installation into an OAuth 2.0 authorization server and OpenID Connect identity provider.

The goal is to let another application authenticate and provision users through Pelican without giving that application unrestricted access to the Pelican API.

<div align="center">
  <img src="docs/assets/oauth-provider-hero.png" alt="Pelican OAuth Provider concept illustration" width="100%">
  <p><em>Concept illustration; not a screenshot of the implemented plugin.</em></p>
</div>

> **Project status:** All implementation phases are complete and have passed unit, static-analysis, live-Pelican (PostgreSQL, MySQL, MariaDB), independent OAuth/OIDC client, real-browser (25/25), and full install/update/disable/uninstall lifecycle verification. The plugin is functionally ready, but no tagged release has been published yet, so this repository is not yet a production-supported download. See `docs/IMPLEMENTATION_PLAN.md` for per-phase status and `docs/TESTING.md` for the verification record.

## Why this project exists

Pelican supports signing in through external identity providers, but it does not currently provide a maintained plugin that lets Pelican act as the identity provider for other applications.

This project will provide:

- OAuth 2.0 authorization-code flow with refresh-token rotation.
- OpenID Connect discovery, JWKS, and UserInfo endpoints.
- Mandatory PKCE using `S256` for every client.
- Administrator-managed OAuth clients and exact redirect URI registration.
- Short-lived, single-use authorization codes.
- Signed RS256 ID tokens and JWT access tokens.
- Encrypted signing keys with rotation and `kid` support.
- Refresh-token reuse detection and token-family revocation.
- Explicit user consent and Pelican MFA enforcement.
- A Filament 5 administration resource and plugin-owned permissions.

## Planned endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/oauth/authorize` | Start authorization |
| `POST` | `/oauth/consent` | Confirm or deny user consent |
| `POST` | `/oauth/token` | Exchange codes or refresh tokens |
| `POST` | `/oauth/revoke` | Revoke tokens |
| `GET` | `/oauth/userinfo` | Return claims allowed by token scopes |
| `GET` | `/.well-known/openid-configuration` | OIDC discovery |
| `GET` | `/oauth/jwks` | Public signing keys |

## Security defaults

- Authorization-code and refresh-token grants only.
- PKCE `S256` required for public and confidential clients.
- `state` required for authorization requests.
- `nonce` required when the `openid` scope is requested.
- Redirect URIs compared exactly; fragments, userinfo, and unsafe schemes rejected.
- HTTPS required except explicitly registered loopback development URIs; loopback HTTP additionally requires `OAUTH_PROVIDER_ALLOW_LOOPBACK_HTTP=true`.
- Redirect URI matching includes the exact port.
- Refresh tokens expire after 30 calendar days, rotate on use, and share a durable family lock with replay revocation.
- Client secrets stored as hashes and displayed only once.
- Authorization-code and refresh-token identifiers stored as hashes.
- Private signing keys encrypted at rest and never served by JWKS.
- Token responses use `Cache-Control: no-store`.
- Authorization endpoints are rate-limited and protected by Pelican's web session, CSRF, and MFA middleware.
- No automatic account linking or account creation based only on an OAuth email claim.

## Technology

- Pelican Panel `^1.0.0-rc.4`
- Plugin API version `1`
- Laravel `13`
- Filament `5`
- PHP `8.4+` for Pelican runtime
- [`league/oauth2-server`](https://github.com/thephpleague/oauth2-server) `^9.5`
- [`lcobucci/jwt`](https://github.com/lcobucci/jwt) `^5.6`
- PHPUnit for security-focused tests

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

The plugin files live at the repository root because the Pelican Hub builds
its downloadable package from the repository archive and requires
`plugin.json` at the root. Development-only files (docs, tests, CI, this
README) are excluded from the package by `.gitattributes` `export-ignore`
rules, and the Hub names the zip root folder after the plugin id.

## Local development

A local PHP 8.2 installation can run syntax checks and isolated unit tests, but Pelican itself requires PHP 8.4 or 8.5.

```bash
cd .  # repository root is the plugin folder
composer install --no-interaction --no-scripts --no-plugins
composer test
```

The first implementation cycle is documented in [docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md).

## Documentation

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
