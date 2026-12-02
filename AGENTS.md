# Agent Instructions

## Mission

Build a clean, secure Pelican Panel plugin that acts as an OAuth 2.0 authorization server and OpenID Connect provider. Read `docs/IMPLEMENTATION_PLAN.md` before starting or resuming implementation.

## Current status

- Repository setup, product scope, and security design are complete.
- Runtime plugin implementation is not complete.
- Do not describe the plugin as production-ready until the release checklist is satisfied.
- Do not mark a plan item complete unless its acceptance criteria are verified.

## Product boundaries

- Pelican is the identity provider.
- External applications are OAuth clients.
- Administrator-managed clients only; no dynamic client registration in the first release.
- Do not modify Pelican core files.
- Do not add implicit, password, client-credentials, or device grants.
- Do not automatically create or link accounts merely because an OAuth identity has an email address.

## Stack and conventions

- Target Pelican `^1.0.0-rc.4`, plugin API `1`, Laravel `13`, Filament `5`, PHP `8.4+`.
- Keep source syntax compatible with PHP 8.2 where practical so pure tests can run locally.
- Plugin code belongs under `src/` at the repository root (the repo IS the plugin folder for Hub publishing), not `app/`.
- Plugin manifest `id` must be `oauth-provider`. The repository root is the plugin folder (Hub publishing requires `plugin.json` at the repo root); the Hub names the download zip root after the id, so the repository directory name itself may differ.
- Namespace: `PanelAuth\OAuthProvider`.
- Use PSR-12, strict types, typed properties, explicit return types, and constructor property promotion.
- Prefer small services and framework primitives over speculative abstraction.
- Register routes explicitly through a `RouteServiceProvider`.
- Prefix plugin migrations with ordered numbers such as `001_`.
- Register Filament resources and custom permissions using Pelican hooks.

## Security requirements

- Treat all HTTP input, headers, stored OAuth metadata, and client configuration as hostile.
- Require PKCE `S256`, `state`, exact redirect URI matching, and explicit consent.
- Never log client secrets, authorization codes, access tokens, refresh tokens, ID tokens, private keys, or session payloads.
- Never place generated secrets or signing keys in source control.
- Use parameterized queries and validated redirects only.
- Hash client secrets, authorization-code IDs, refresh-token IDs, and token `jti` values before storage.
- Encrypt signing private keys at rest using Laravel `Crypt`.
- Use constant-time comparisons for secrets, PKCE verifiers, and replay identifiers.
- Protect authorization and consent routes with `web`, `auth:web`, CSRF, Pelican MFA middleware, and throttling.
- Do not put public OAuth routes in Pelican's global `api` middleware group because that group requires `auth:sanctum`.
- Return `Cache-Control: no-store` on token, revocation, UserInfo, and authorization responses.
- Return generic protocol errors; never expose stack traces or dependency internals.
- Verify dependencies with Composer audit before release.

## OAuth/OIDC decisions

- Grants: `authorization_code` and `refresh_token` only.
- Scopes: `openid`, `profile`, `email`.
- Redirect URI policy: HTTPS except explicit loopback development registrations.
- Authorization-code lifetime: 60 seconds.
- Access-token lifetime: 1 hour.
- Refresh-token lifetime: 30 days.
- ID-token lifetime: 5 minutes.
- Refresh tokens rotate; reuse revokes the entire token family.
- Access tokens and ID tokens use RS256.
- `sub` is the immutable Pelican `User::$uuid`.
- Pelican does not track verified email; never emit `email_verified: true` based solely on a Pelican address.
- Refresh responses do not issue a new ID token.

## Testing rules

- Write a failing test before implementing non-trivial behavior.
- Cover redirect validation, PKCE, scopes, secret hashing, JWT/JWK behavior, replay handling, and authorization boundaries.
- Run the smallest relevant test first, then the full suite.
- Use real implementations before mocks.
- Full Pelican integration tests require a PHP 8.4+ Pelican environment and must be reported separately from unit tests.
- A green unit suite does not prove Filament, migration, session, MFA, or live endpoint integration.

## Git and external actions

- Do not commit `.env`, credentials, `vendor/`, generated keys, or local research data.
- Do not push, publish releases, rotate live keys, or modify hosted panels without explicit user authorization.
- Keep pull requests focused and update relevant documentation in the same change.

## Starting a fresh session

1. Read this file.
2. Read `docs/IMPLEMENTATION_PLAN.md`.
3. Read only the architecture and threat-model sections relevant to the task.
4. Inspect the existing source and nearest tests before editing.
5. Update the plan when scope, risks, or completion status changes.
