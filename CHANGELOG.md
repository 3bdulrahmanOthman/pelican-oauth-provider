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

### Planned

- Authorization-code and refresh-token grants.
- Mandatory PKCE `S256` and explicit consent.
- OIDC discovery, JWKS, ID tokens, and UserInfo.
- Encrypted signing-key management and rotation.
- Replay protection and token-family revocation.
- Filament client administration and custom permissions.
