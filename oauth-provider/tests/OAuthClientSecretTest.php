<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests;

use PanelAuth\OAuthProvider\Exceptions\InvalidClientSecretException;
use PanelAuth\OAuthProvider\Services\OAuthClientSecret;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class OAuthClientSecretTest extends TestCase
{
    public function test_it_generates_url_safe_high_entropy_credentials(): void
    {
        $credentials = new OAuthClientSecret;

        $clientId = $credentials->generateClientId();
        $secret = $credentials->generateSecret();

        self::assertMatchesRegularExpression('/\A[A-Za-z0-9_-]{43}\z/', $clientId);
        self::assertMatchesRegularExpression('/\A[A-Za-z0-9_-]{43}\z/', $secret);
        self::assertNotSame($clientId, $secret);
        self::assertNotSame($clientId, $credentials->generateClientId());
        self::assertNotSame($secret, $credentials->generateSecret());
    }

    public function test_it_hashes_secrets_without_storing_the_plaintext(): void
    {
        $credentials = new OAuthClientSecret;
        $secret = $credentials->generateSecret();

        $hash = $credentials->hash($secret);

        self::assertMatchesRegularExpression('/\A[0-9a-f]{64}\z/', $hash);
        self::assertNotSame($secret, $hash);
        self::assertSame($hash, $credentials->hash($secret));
        self::assertTrue($credentials->verify($secret, $hash));
    }

    public function test_it_rejects_a_non_matching_secret(): void
    {
        $credentials = new OAuthClientSecret;
        $hash = $credentials->hash($credentials->generateSecret());

        self::assertFalse($credentials->verify($credentials->generateSecret(), $hash));
    }

    #[DataProvider('invalidSecrets')]
    public function test_it_rejects_malformed_secrets(string $secret): void
    {
        $credentials = new OAuthClientSecret;

        $this->expectException(InvalidClientSecretException::class);

        $credentials->hash($secret);
    }

    public static function invalidSecrets(): array
    {
        return [
            'empty' => [''],
            'too short' => [str_repeat('a', 42)],
            'too long' => [str_repeat('a', 44)],
            'invalid character' => [str_repeat('a', 42).'!'],
            'padding' => [str_repeat('a', 42).'='],
        ];
    }

    #[DataProvider('invalidHashes')]
    public function test_it_rejects_malformed_stored_hashes(string $hash): void
    {
        $credentials = new OAuthClientSecret;

        $this->expectException(InvalidClientSecretException::class);

        $credentials->verify($credentials->generateSecret(), $hash);
    }

    public static function invalidHashes(): array
    {
        return [
            'empty' => [''],
            'too short' => [str_repeat('a', 63)],
            'too long' => [str_repeat('a', 65)],
            'non hexadecimal' => [str_repeat('g', 64)],
            'uppercase' => [str_repeat('A', 64)],
        ];
    }

    public function test_it_rejects_a_malformed_secret_during_verification(): void
    {
        $credentials = new OAuthClientSecret;

        $this->expectException(InvalidClientSecretException::class);

        $credentials->verify('short', str_repeat('a', 64));
    }
}
