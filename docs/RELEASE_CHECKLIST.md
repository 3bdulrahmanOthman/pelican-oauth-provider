# Release Checklist

Use this checklist for every plugin release. A release must not be published with unchecked required items unless the maintainer explicitly documents and approves the exception.

## Version and compatibility

- [x] Choose a semantic version and update `plugin.json`, package metadata, and changelog. Version `0.2.0` set in `plugin.json`; CHANGELOG updated through the CSP fix.
- [x] Verify the target Pelican version and plugin API version. `panel_version: ^1.0.0-rc.4`, `api_version: 1`; installed and ran on a live Pelican 1.0.0-rc.4 panel.
- [x] Confirm PHP, Laravel, Filament, League OAuth2 Server, and JWT dependency compatibility. Verified live in the Pelican image: PHP 8.5.13, Laravel 13.43.0, Filament 5.11.4, league/oauth2-server 9.5, lcobucci/jwt 5.6; host unit suite on PHP 8.2.
- [x] Document breaking changes and upgrade steps. INSTALL.md upgrade section covers `p:plugin:update` and APP_KEY-rotation caveats; no breaking changes since there is no prior public release.
- [x] Remove runtime `meta` from `plugin.json` before packaging. The committed manifest carries no `meta`; Pelican injects it only into the installed copy.

## Security

- [x] Review all changes affecting authentication, authorization, consent, MFA, scopes, redirects, tokens, or keys. Two independent audits over the final diff; all findings applied.
- [x] Verify PKCE is mandatory for all clients. Enforced at authorization and exchange, canonical 43-char S256 challenges; unit + live browser verified.
- [x] Verify authorization codes are short-lived and single-use under concurrency. 60-second lifetime, row-locked atomic consume; live PostgreSQL harness proved second-consumer blocking.
- [x] Verify refresh rotation and token-family reuse revocation. Rotation without new ID tokens; reuse revokes the whole family — proven in unit, live harness, and real browser.
- [x] Verify JWKS contains only public keys. Public parameters only, checked live after the full lifecycle restore.
- [x] Verify private keys and client secrets are absent from source, logs, packages, and repository history. Secret scan over all tracked files and history clean; keys live only in the encrypted key store.
- [x] Verify token and authorization responses use `Cache-Control: no-store`. Asserted in unit tests and observed live on token/UserInfo/authorization responses.
- [x] Confirm no `email_verified: true` claim is emitted without a trusted verification source. Never emitted; asserted in unit tests and inspected in a live ID token.
- [x] Run Composer audit and resolve or document reachable findings. Locked audit: no advisories.
- [x] Run secret scanning and remove any false-positive leakage. Clean scan; nothing removed or waived.
- [x] Complete an independent security review. Full-plugin audit: Approve with minor notes (all applied). CSP fix audit: Approve with minor notes (all applied).

## Tests

- [x] `composer validate --strict` passes.
- [x] `composer test` passes. 632 tests, 5,369 assertions, 5 expected Windows-only skips on the host; full suite also green in the Linux Pelican image.
- [x] `composer lint` passes. Pint: 160 files.
- [x] PHP syntax checks pass.
- [x] Repository migration and concurrency tests pass. Including the live PostgreSQL lock/replay harness.
- [x] Filament resource and permission tests pass. Unit tests plus live `Role::getPermissionList()` verification.
- [x] Full Pelican integration tests pass on PHP 8.4+. 623+-test suite in the PHP 8.5.13 Pelican image, live HTTP endpoints, and the live e2e harness.
- [x] An independent OAuth/OIDC client completes authorization, refresh, replay, and revocation tests. `firebase/php-jwt` verified live ID/access tokens against the published JWKS and rejected tampered/foreign-signed tokens; full code-exchange/refresh/replay/revocation flows exercised against the real server.
- [x] Plugin install, update, disable, and uninstall are verified. Full lifecycle run on the staging panel (see `docs/IMPLEMENTATION_PLAN.md`, Phase 8): disable → 404, re-enable → 200, folder sync 0.1.0→0.2.0, `--delete` dropped all tables and files, then restored from a verified `pg_dump` backup and reinstalled 0.2.0 successfully.

## Package

- [x] Exclude `vendor/`, `.env`, caches, logs, tests containing secrets, generated keys, and local research directories. Nothing of these kinds is tracked; the release diff and tracked-file list confirm it.
- [x] Validate the archive contents and plugin manifest. Manifest validated (`PluginManifestTest`, strict composer validate); folder layout is the release form.
- [x] Confirm the package contains migrations, views, translations, config, routes, and source required at runtime. All present and exercised live; routes are registered through the plugin `RouteServiceProvider`.
- [ ] Test installation from the archive in a clean development panel. (Publication-stage step; the maintainer installs/publishes the Hub package personally.)
- [ ] Generate checksums for published artifacts. (Publication-stage step, produced with the maintained release.)

## Publication

- [x] Update installation and upgrade documentation. INSTALL.md and README updated through Phase 9.
- [ ] Obtain maintainer approval for the release and public Hub publication. (The maintainer is handling publication directly.)
- [ ] Tag the exact tested commit. (Awaiting maintainer decision on the tag.)
- [ ] Publish release notes with security-relevant changes and known limitations. (Produced with the maintainer's publication.)
- [ ] Publish the Pelican Hub package and `update.json` if applicable. (The maintainer publishes this personally.)
- [ ] Verify the published download and update flow. (After publication.)
- [ ] Monitor initial reports and be ready to revoke credentials or keys if necessary. (Post-publication operational step.)
