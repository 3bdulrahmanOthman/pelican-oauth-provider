<?php

declare(strict_types=1);

return [
    'enabled' => filter_var(env('OAUTH_PROVIDER_ENABLED', false), FILTER_VALIDATE_BOOL),

    'signing_keys' => [
        'directory' => env('OAUTH_PROVIDER_KEY_DIRECTORY', storage_path('oauth-provider/keys')),
        'rsa_bits' => 3072,
    ],
];
