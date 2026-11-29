# Security Policy

## Supported versions

This project is currently in development and has no production-supported release. Security fixes target the default branch until the first stable release is published.

| Version | Security support |
| --- | --- |
| Development branch | Active development |
| Released versions | Will be listed here after the first stable release |

## Reporting a vulnerability

Please do not open a public issue for a suspected vulnerability.

Use GitHub's private vulnerability reporting:

[Report a vulnerability](https://github.com/3bdulrahmanOthman/pelican-oauth-provider/security/advisories/new)

Include, where possible:

- A concise description of the issue.
- Affected endpoint or component.
- Reproduction steps without real user data.
- Potential impact.
- Suggested remediation, if known.
- Whether the issue involves token replay, authorization bypass, key exposure, redirect validation, or claim forgery.

Never include live client secrets, authorization codes, access tokens, refresh tokens, ID tokens, private signing keys, or personal user data in a report.

## Scope

Security issues in the following areas are especially relevant:

- OAuth authorization-code and refresh-token flows.
- PKCE, state, nonce, and redirect URI validation.
- Client authentication and secret storage.
- Consent and MFA enforcement.
- JWT/ID-token signing and validation.
- Signing-key storage and rotation.
- UserInfo claim disclosure.
- Token replay and revocation.
- Filament administration permissions.
- Dependency and supply-chain vulnerabilities.

Pelican Panel core vulnerabilities should be reported to the [Pelican Panel project](https://github.com/pelican/panel/security) rather than duplicated here.

## Response expectations

Maintainers aim to acknowledge a private report within 48 hours and provide an initial assessment within 7 days. Complex issues may take longer. Please keep reproduction details private until a fix or coordinated disclosure is agreed.

## Secure configuration expectations

- Use HTTPS for all non-loopback deployments.
- Protect the Pelican application key and encrypted signing-key backups.
- Restrict filesystem permissions on plugin key storage.
- Keep Pelican, the plugin, PHP, and Composer dependencies updated.
- Register only redirect URIs controlled by trusted client applications.
- Keep `OAUTH_PROVIDER_ALLOW_LOOPBACK_HTTP=false` in production; enable it only for local loopback development registrations.
- Rotate a client secret immediately if it may have been exposed.
- Do not enable debug mode on a production issuer.
