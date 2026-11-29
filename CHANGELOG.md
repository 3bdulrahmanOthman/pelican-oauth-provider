# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project aims to follow [Semantic Versioning](https://semver.org/) once a stable release is published.

## [Unreleased]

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

### Planned

- Authorization-code and refresh-token grants.
- Mandatory PKCE `S256` and explicit consent.
- OIDC discovery, JWKS, ID tokens, and UserInfo.
- Signing-key rotation and active-key management.
- Replay protection and token-family revocation.
- Filament client administration and custom permissions.
