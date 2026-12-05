<?php

declare(strict_types=1);

return [
    'enabled' => filter_var(env('OAUTH_PROVIDER_ENABLED', false), FILTER_VALIDATE_BOOL),

    'issuer' => rtrim((string) env('OAUTH_PROVIDER_ISSUER', config('app.url')), '/'),

    'allow_loopback_http' => filter_var(env('OAUTH_PROVIDER_ALLOW_LOOPBACK_HTTP', false), FILTER_VALIDATE_BOOL),

    'metadata_cache_seconds' => filter_var(env('OAUTH_PROVIDER_METADATA_CACHE_SECONDS', 300), FILTER_VALIDATE_INT),

    'consent_lifetime_seconds' => filter_var(env('OAUTH_PROVIDER_CONSENT_LIFETIME_SECONDS', 600), FILTER_VALIDATE_INT),

    'signing_keys' => [
        'directory' => env('OAUTH_PROVIDER_KEY_DIRECTORY', storage_path('oauth-provider/keys')),
        'rsa_bits' => 3072,
        'retention_seconds' => filter_var(env('OAUTH_PROVIDER_KEY_RETENTION_SECONDS', 7200), FILTER_VALIDATE_INT),

        // Cross-process lock for key mutations. The application's default cache
        // store must support cache locks (redis, memcached, database, dynamodb,
        // or file); otherwise key operations fail closed. The wait is bounded in
        // seconds and the lock expires shortly after the wait so a crashed
        // holder cannot block key rotation forever.
        'lock' => env('OAUTH_PROVIDER_KEY_LOCK', 'oauth-provider:signing-keys'),
        'lock_wait_seconds' => filter_var(env('OAUTH_PROVIDER_KEY_LOCK_WAIT_SECONDS', 10), FILTER_VALIDATE_INT),
    ],

    'pruning' => [
        'grace_seconds' => filter_var(env('OAUTH_PROVIDER_PRUNE_GRACE_SECONDS', 86400), FILTER_VALIDATE_INT),
    ],
];
