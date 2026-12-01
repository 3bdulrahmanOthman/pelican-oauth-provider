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

## Application-key rotation

Pelican's `APP_KEY` protects the plugin's encrypted RSA private keys. The plugin also derives League's opaque authorization-code and refresh-token payload key from `APP_KEY`. Rotating `APP_KEY` is therefore separate from rotating RSA signing keys and invalidates existing OAuth grants by design.

Use Laravel's `APP_PREVIOUS_KEYS` transition to keep encrypted signing keys, session cookies, and other supported Pelican data readable while old key material is retired. Never print keys, put them in shell arguments, or commit them to source control. A documented procedure does not authorize rotation on a hosted panel; obtain the operator's explicit approval first.

1. Schedule a maintenance window, stop or drain application traffic and workers, and set `OAUTH_PROVIDER_ENABLED=false`. Clear cached configuration and restart PHP processes so the disabled state is active.
2. Create protected backups of the Pelican database and the plugin signing-key directory. Verify that the backups can be restored without exposing private keys.
3. From the Pelican application directory, run `php artisan oauth-provider:invalidate-grants`. It transactionally sets the first `revoked_at` timestamp on authorization codes, access tokens, refresh tokens, and token families. It preserves client registrations and existing revocation timestamps; rerunning it is safe. Confirm the command exits successfully before continuing.
4. Generate a new 32-byte application key through the deployment's secret-management process. Set the new value as `APP_KEY` and retain the old value in Laravel's `APP_PREVIOUS_KEYS` list. Keep both values in the protected secret store, not in documentation or source.
5. Clear cached configuration, rebuild it if the deployment uses configuration caching, and restart PHP-FPM, queue workers, schedulers, and other long-lived processes. Verify that Pelican still boots and previously encrypted session data remains usable during the transition.
6. Run `php artisan oauth-provider:reencrypt-signing-keys`. The command decrypts every private key with the current or previous Laravel keys, validates its RSA pairing with the stored public key, and atomically rewrites the encrypted record with the current key. It preserves key IDs, public JWKs, creation and retirement timestamps, and the active pointer. If it fails, keep `APP_PREVIOUS_KEYS` configured and retry; a later file failure may leave earlier records already re-encrypted.
7. Verify signing-key loading, unchanged public JWKS entries, and a fresh authorization-code exchange, refresh rotation, revocation, and UserInfo request. Confirm old OAuth grants remain revoked. Do not re-enable the provider until these checks pass.
8. Remove the old application key from `APP_PREVIOUS_KEYS` only after every required Pelican encrypted value, session cookie, and backup-dependent recovery path has transitioned away from it. The plugin command migrates signing-key records only; it does not rewrite unrelated Pelican data. Clear configuration and restart processes again, then repeat the fresh-flow verification before setting `OAUTH_PROVIDER_ENABLED=true`.

Existing League-encrypted codes and refresh tokens intentionally cannot decrypt after `APP_KEY` changes because the plugin derives a domain-separated payload key directly from the current application key. Laravel previous-key decryption does not apply to that derived key. JWT access and ID tokens remain signed by the retained RSA keys and still require unexpired, unrevoked database state; the invalidation step revokes all outstanding OAuth grants, so clients must obtain new ones.

If verification fails during the transition, keep the old key in `APP_PREVIOUS_KEYS` and the provider disabled. Restore the protected database/key-directory backup only under the approved recovery procedure. Removing the previous key before required encrypted data has migrated causes fail-closed decryption failures.

## Signing-key generation and rotation

RSA signing keys are separate from Laravel's `APP_KEY`. The plugin bootstraps its first key automatically when the provider is enabled; operators can also manage keys explicitly. None of these commands print private key material, and rerunning them is safe.

1. Inspect the current keys from the Pelican application directory: `php artisan oauth-provider:keys`. The table lists each key ID, creation and retirement timestamps (UTC), and which key is active. If no keys exist, the command says so without creating one.
2. To create the first key without waiting for traffic: `php artisan oauth-provider:keys --generate`. The command is idempotent — an existing active key is reused, never replaced.
3. To rotate signing keys (routine hygiene or suspected key compromise): `php artisan oauth-provider:keys --rotate`. A new key is generated, activated, and the previous key is retired. Retired keys remain in JWKS and can still validate unexpired tokens until the retention window (`OAUTH_PROVIDER_KEY_RETENTION_SECONDS`, default 7200, minimum 3660) expires. Rotation does not revoke grants and does not require a maintenance window.
4. After rotation, verify `GET /oauth/jwks` lists both the new and retained keys and that a fresh authorization-code exchange succeeds. Clients that cache JWKS pick up the new key on their next refresh.
5. If a signing key may have been exposed, rotate immediately and additionally revoke the affected clients' credentials through the admin panel's client-secret rotation, which revokes that client's token families, access tokens, refresh tokens, and pending authorization codes.

`--generate` and `--rotate` cannot be combined. Store backups of the key directory protected by the same controls as `APP_KEY`; a key-directory backup is only useful together with the application key that encrypts it.

## Credential pruning and scheduling

`php artisan oauth-provider:prune` deletes expired authorization codes, access tokens, and refresh tokens once their expiry plus a grace window (`OAUTH_PROVIDER_PRUNE_GRACE_SECONDS`, default 86400) has passed, removes token families that no longer have any referencing tokens and were last updated before that window, and prunes retired signing keys past their retention window. It never deletes the active signing key, never deletes unexpired credentials, and keeps revoked-but-unexpired refresh tokens so replay detection still works. Credential deletions are committed in one transaction and their per-category counts are printed before signing-key pruning runs; if key pruning then fails, the command exits non-zero with a generic message and the already-committed credential deletions stand. The command is safe to rerun.

The plugin registers this command on Laravel's scheduler as a daily task with `withoutOverlapping()`, which uses a cache-backed mutex to prevent a slow run from overlapping the next scheduled run. For the schedule to execute, the panel host must run Laravel's scheduler cron (`php artisan schedule:run` every minute). Verify registration with `php artisan schedule:list`; if a run is stuck after a host failure, `php artisan schedule:clear-cache` releases the mutex.

Pruning is non-destructive to live grants and may run while the provider is enabled. Do not shorten the grace window below the longest credential lifetime you need for replay detection, and do not set the signing-key retention below its 3660-second minimum — the plugin rejects invalid values.
