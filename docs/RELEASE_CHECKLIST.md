# Release Checklist

Use this checklist for every plugin release. A release must not be published with unchecked required items unless the maintainer explicitly documents and approves the exception.

## Version and compatibility

- [ ] Choose a semantic version and update `plugin.json`, package metadata, and changelog.
- [ ] Verify the target Pelican version and plugin API version.
- [ ] Confirm PHP, Laravel, Filament, League OAuth2 Server, and JWT dependency compatibility.
- [ ] Document breaking changes and upgrade steps.
- [ ] Remove runtime `meta` from `plugin.json` before packaging.

## Security

- [ ] Review all changes affecting authentication, authorization, consent, MFA, scopes, redirects, tokens, or keys.
- [ ] Verify PKCE is mandatory for all clients.
- [ ] Verify authorization codes are short-lived and single-use under concurrency.
- [ ] Verify refresh rotation and token-family reuse revocation.
- [ ] Verify JWKS contains only public keys.
- [ ] Verify private keys and client secrets are absent from source, logs, packages, and repository history.
- [ ] Verify token and authorization responses use `Cache-Control: no-store`.
- [ ] Confirm no `email_verified: true` claim is emitted without a trusted verification source.
- [ ] Run Composer audit and resolve or document reachable findings.
- [ ] Run secret scanning and remove any false-positive leakage.
- [ ] Complete an independent security review.

## Tests

- [ ] `composer validate --strict` passes.
- [ ] `composer test` passes.
- [ ] `composer lint` passes.
- [ ] PHP syntax checks pass.
- [ ] Repository migration and concurrency tests pass.
- [ ] Filament resource and permission tests pass.
- [ ] Full Pelican integration tests pass on PHP 8.4+.
- [ ] An independent OAuth/OIDC client completes authorization, refresh, replay, and revocation tests.
- [ ] Plugin install, update, disable, and uninstall are verified.

## Package

- [ ] Exclude `vendor/`, `.env`, caches, logs, tests containing secrets, generated keys, and local research directories.
- [ ] Validate the archive contents and plugin manifest.
- [ ] Confirm the package contains migrations, views, translations, config, routes, and source required at runtime.
- [ ] Test installation from the archive in a clean development panel.
- [ ] Generate checksums for published artifacts.

## Publication

- [ ] Update installation and upgrade documentation.
- [ ] Obtain maintainer approval for the release and public Hub publication.
- [ ] Tag the exact tested commit.
- [ ] Publish release notes with security-relevant changes and known limitations.
- [ ] Publish the Pelican Hub package and `update.json` if applicable.
- [ ] Verify the published download and update flow.
- [ ] Monitor initial reports and be ready to revoke credentials or keys if necessary.
