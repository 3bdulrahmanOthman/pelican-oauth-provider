<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Support;

use PanelAuth\OAuthProvider\Contracts\KeyEncryptor;
use RuntimeException;

final class AuthenticatedTestKeyEncryptor implements KeyEncryptor
{
    private const KEY = 'pelican-oauth-provider-test-only-encryption-key';

    public function encrypt(string $plaintext): string
    {
        $iv = random_bytes(12);
        $tag = '';
        $ciphertext = openssl_encrypt(
            $plaintext,
            'aes-256-gcm',
            hash('sha256', self::KEY, true),
            OPENSSL_RAW_DATA,
            $iv,
            $tag,
            '',
            16,
        );

        if ($ciphertext === false) {
            throw new RuntimeException('Test encryption failed.');
        }

        return base64_encode($iv.$tag.$ciphertext);
    }

    public function decrypt(string $ciphertext): string
    {
        $decoded = base64_decode($ciphertext, true);

        if ($decoded === false || strlen($decoded) < 28) {
            throw new RuntimeException('Test decryption failed.');
        }

        $plaintext = openssl_decrypt(
            substr($decoded, 28),
            'aes-256-gcm',
            hash('sha256', self::KEY, true),
            OPENSSL_RAW_DATA,
            substr($decoded, 0, 12),
            substr($decoded, 12, 16),
        );

        if ($plaintext === false) {
            throw new RuntimeException('Test decryption failed.');
        }

        return $plaintext;
    }
}
