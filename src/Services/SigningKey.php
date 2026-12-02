<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Services;

use OpenSSLAsymmetricKey;

final class SigningKey
{
    public function __construct(
        public readonly string $kid,
        public readonly OpenSSLAsymmetricKey $privateKey,
        public readonly OpenSSLAsymmetricKey $publicKey,
    ) {}
}
