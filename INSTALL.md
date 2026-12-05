# Installation and Upgrade

This guide covers installing the Pelican OAuth Provider plugin into a Pelican Panel installation, configuring it, registering OAuth clients, and upgrading safely between versions.

> **Status:** The latest tagged release is pre-1.0 and labelled **BETA**. It has passed unit, static-analysis, live-Pelican database, independent OAuth/OIDC client, and real-browser verification, but it does not yet have a production track record. Pin a known version and test your client integration before relying on it.

## Requirements

- Pelican Panel `^1.0.0-rc.4` (plugin API version `1`).
- PHP `8.4+` on the panel host.
- A supported database: PostgreSQL 16, MySQL 8.4, or MariaDB 11.4.
- A running Laravel scheduler (`php artisan schedule:run` every minute via cron) so credential pruning runs.
- A default cache store that supports Laravel cache locks: `redis`, `memcached`, `database`, `dynamodb`, or `file`. The key store serializes signing-key changes through `Cache::lock`; if the configured store has no lock support the key commands and endpoints fail closed rather than run unlocked. `array` is only suitable for tests.

## Install

1. Obtain the plugin package or repository into the panel's `plugins/` directory as `plugins/oauth-provider`. The folder name **must** equal the manifest `id` (`oauth-provider`) or Pelican marks the plugin `errored`.
2. Install the plugin and its Composer dependencies from the Pelican application directory:

   ```bash
   php artisan p:plugin:install oauth-provider
   php artisan p:plugin:composer
   ```

   Plugin install/update may run as queued jobs. If the admin **Install** button appears to do nothing, ensure a queue worker is running, or use the CLI commands above.

3. Confirm the plugin is enabled:

   ```bash
   php artisan p:plugin:list
   ```

   It should report `enabled`. If it reports `errored`, fix the cause and run `php artisan p:plugin:uninstall oauth-provider --delete` before reinstalling.

## Configure

Set these in the panel `.env`. The provider stays disabled until you opt in.

| Variable | Default | Purpose |
| --- | --- | --- |
| `OAUTH_PROVIDER_ENABLED` | `false` | Master switch. Leave `false` until configured and verified. |
| `OAUTH_PROVIDER_ISSUER` | `APP_URL` | Public issuer/URL base. The discovery `issuer` and all endpoint URLs derive from it. Must be `https://` in production. |
| `OAUTH_PROVIDER_ALLOW_LOOPBACK_HTTP` | `false` | Enables `http://127.0.0.1`/`http://localhost` redirects **for local development only**. Never enable in production. |
| `OAUTH_PROVIDER_KEY_DIRECTORY` | `storage/oauth-provider/keys` | Directory for encrypted RSA signing keys. |
| `OAUTH_PROVIDER_KEY_RETENTION_SECONDS` | `7200` | How long retired signing keys stay valid for token checks. Minimum `3660` (covers the one-hour access-token lifetime); invalid values fail closed. |
| `OAUTH_PROVIDER_PRUNE_GRACE_SECONDS` | `86400` | Extra time past expiry before credentials are pruned. Do not shorten below the replay-detection window you need. |
| `OAUTH_PROVIDER_METADATA_CACHE_SECONDS` | `300` | Discovery/JWKS public cache lifetime. |
| `OAUTH_PROVIDER_CONSENT_LIFETIME_SECONDS` | `600` | Consent prompt lifetime. |
| `OAUTH_PROVIDER_KEY_LOCK` | `oauth-provider:signing-keys` | Cache-lock name used to serialize signing-key mutations. Charset `A–Z a–z 0–9 : . _ -`, max 128. |
| `OAUTH_PROVIDER_KEY_LOCK_WAIT_SECONDS` | `10` | Bounded wait for a contended key lock before failing closed. Range `1`–`60`. |

After changing `.env`, clear caches and restart long-lived processes:

```bash
php artisan optimize:clear
```

The plugin will refuse a non-`https` issuer unless loopback development is explicitly enabled.

## First-run key setup

Signing keys bootstrap automatically on first use when the provider is enabled. You can also manage them explicitly (none of these print key material):

```bash
php artisan oauth-provider:keys              # status table
php artisan oauth-provider:keys --generate   # idempotently create the first key
php artisan oauth-provider:keys --rotate     # rotate; previous key retired for the retention window
```

Protect the key directory with the same controls as `APP_KEY`. A key-directory backup is only useful together with the application key that encrypts it, so back them up together and never commit either.

## Register an OAuth client

1. Sign in to the Pelican admin panel and open **OAuth Clients** (permission `oauthClient`).
2. Create a client: choose public (PKCE-only) or confidential (secret), and register one or more exact redirect URIs. Redirect URIs must be `https://` except explicit loopback development registrations.
3. For confidential clients, copy the one-time secret shown after creation or rotation; it is displayed only once and stored only as a hash.

## Verify

```bash
php artisan schedule:list        # shows: 0 0 * * * php artisan oauth-provider:prune
curl -s https://<issuer>/.well-known/openid-configuration | jq .
curl -s https://<issuer>/oauth/jwks | jq '.keys[].kid'
```

Then complete one real authorization-code exchange from a client application with PKCE `S256`, `state`, and consent, and confirm the token endpoint returns access and ID tokens with `Cache-Control: no-store`.

## Upgrade

1. Back up the panel database and the plugin signing-key directory first.
2. Fetch the new plugin version into `plugins/oauth-provider`, then run:

   ```bash
   php artisan p:plugin:update oauth-provider
   php artisan p:plugin:composer
   php artisan optimize:clear
   ```

   Migrations run in filename order and are reversible; each migration's `down()` drops only the table it created. Migrations are verified reversible on PostgreSQL.
3. Re-run the verification steps above. If the release notes list breaking changes, follow their specific instructions.

Do not run a destructive `p:plugin:uninstall` on a production panel unless you intend to drop the OAuth tables; uninstalling rolls back the plugin migrations. If you do run `--delete` and later want to reinstall, the deleted-and-removed folder leaves files owned by the CLI user (often root); run `chown -R www-data:www-data plugins/oauth-provider` before reinstalling so the installer can write `plugin.json`.

## Rotating the application key

`APP_KEY` encrypts the plugin's RSA private keys and also derives League's opaque credential key. Rotating it is a separate operation from rotating RSA signing keys and invalidates existing grants by design. The full procedure — disabling the provider, backup, `oauth-provider:invalidate-grants`, generating the new key, `APP_PREVIOUS_KEYS`, `oauth-provider:reencrypt-signing-keys`, verification, and retirement — is documented in `SECURITY.md`. Obtain the operator's explicit approval before rotating keys on a hosted panel.
