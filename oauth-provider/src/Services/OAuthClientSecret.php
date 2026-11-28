<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Services;

use PanelAuth\OAuthProvider\Exceptions\InvalidClientSecretException;

final class OAuthClientSecret
{
    private const CREDENTIAL_PATTERN = '/\A[A-Za-z0-9_-]{43}\z/';

    private const HASH_PATTERN = '/\A[0-9a-f]{64}\z/';

    public function generateClientId(): string
    {
        return $this->base64UrlEncode(random_bytes(32));
    }

    public function generateSecret(): string
    {
        return $this->base64UrlEncode(random_bytes(32));
    }

    public function hash(string $secret): string
    {
        $this->assertValidSecret($secret);

        return hash('sha256', $secret);
    }

    public function verify(string $secret, string $hash): bool
    {
        $this->assertValidSecret($secret);

        if (preg_match(self::HASH_PATTERN, $hash) !== 1) {
            throw new InvalidClientSecretException;
        }

        return hash_equals($this->hash($secret), $hash);
    }

    private function assertValidSecret(string $secret): void
    {
        if (preg_match(self::CREDENTIAL_PATTERN, $secret) !== 1) {
            throw new InvalidClientSecretException;
        }
    }

    private function base64UrlEncode(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }
}
