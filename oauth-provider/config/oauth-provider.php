<?php

declare(strict_types=1);

return [
    'enabled' => filter_var(env('OAUTH_PROVIDER_ENABLED', false), FILTER_VALIDATE_BOOL),

    'issuer' => rtrim((string) env('OAUTH_PROVIDER_ISSUER', config('app.url')), '/'),

    'allow_loopback_http' => filter_var(env('OAUTH_PROVIDER_ALLOW_LOOPBACK_HTTP', false), FILTER_VALIDATE_BOOL),

    'signing_keys' => [
        'directory' => env('OAUTH_PROVIDER_KEY_DIRECTORY', storage_path('oauth-provider/keys')),
        'rsa_bits' => 3072,
        'retention_seconds' => filter_var(env('OAUTH_PROVIDER_KEY_RETENTION_SECONDS', 7200), FILTER_VALIDATE_INT),
    ],
];
