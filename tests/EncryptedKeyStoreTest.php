<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests;

use FilesystemIterator;
use OpenSSLAsymmetricKey;
use PanelAuth\OAuthProvider\Exceptions\KeyStorageException;
use PanelAuth\OAuthProvider\Services\EncryptedKeyStore;
use PanelAuth\OAuthProvider\Tests\Support\AuthenticatedTestKeyEncryptor;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use SplFileInfo;

final class EncryptedKeyStoreTest extends TestCase
{
    private string $directory;

    private EncryptedKeyStore $store;

    protected function setUp(): void
    {
        $this->directory = sys_get_temp_dir().'/pelican-oauth-provider-'.bin2hex(random_bytes(8));
        $this->store = $this->makeStore($this->directory);
    }

    private function makeStore(string $directory, int $rsaBits = 2048, int $lockWaitSeconds = 2): EncryptedKeyStore
    {
        return new EncryptedKeyStore(
            $directory,
            new AuthenticatedTestKeyEncryptor,
            $rsaBits,
            'oauth-provider:test-lock',
            $lockWaitSeconds,
        );
    }

    protected function tearDown(): void
    {
        if (! is_dir($this->directory)) {
            return;
        }

        $iterator = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($this->directory, FilesystemIterator::SKIP_DOTS),
            RecursiveIteratorIterator::CHILD_FIRST,
        );

        /** @var SplFileInfo $file */
        foreach ($iterator as $file) {
            if ($file->isDir()) {
                rmdir($file->getPathname());
            } else {
                unlink($file->getPathname());
            }
        }

        rmdir($this->directory);
    }

    public function test_it_stores_only_encrypted_private_key_material(): void
    {
        $kid = $this->store->create();
        $path = $this->directory.'/'.$kid.'.json';
        $contents = (string) file_get_contents($path);
        $record = json_decode($contents, true, 512, JSON_THROW_ON_ERROR);

        self::assertMatchesRegularExpression('/\A[A-Za-z0-9_-]{22}\z/', $kid);
        self::assertFileExists($path);
        self::assertStringNotContainsString('PRIVATE KEY', $contents);
        self::assertStringNotContainsString('BEGIN RSA', $contents);
        self::assertSame(1, $record['version']);
        self::assertSame('RS256', $record['algorithm']);
        self::assertSame($kid, $record['kid']);
        self::assertIsInt($record['created_at']);
        self::assertGreaterThan(0, $record['created_at']);
        self::assertNull($record['retired_at']);
        self::assertStringContainsString('BEGIN PUBLIC KEY', $record['public_key']);
        self::assertIsString($record['private_key']);
        self::assertNotSame('', $record['private_key']);
        self::assertSame([$kid.'.json'], array_values(array_diff(scandir($this->directory), ['.', '..'])));
    }

    public function test_it_can_decrypt_the_stored_private_key_for_signing(): void
    {
        $kid = $this->store->create();
        $privateKey = $this->store->privateKey($kid);
        $publicKey = $this->store->publicKey($kid);
        $signature = '';

        self::assertTrue(openssl_sign('key-store-round-trip', $signature, $privateKey, OPENSSL_ALGO_SHA256));
        self::assertSame(1, openssl_verify('key-store-round-trip', $signature, $publicKey, OPENSSL_ALGO_SHA256));
    }

    public function test_it_exports_only_public_jwk_parameters(): void
    {
        $kid = $this->store->create();
        $jwk = $this->store->publicJwk($kid);

        self::assertEqualsCanonicalizing(['kty', 'n', 'e', 'kid', 'use', 'alg'], array_keys($jwk));
        self::assertSame('RSA', $jwk['kty']);
        self::assertSame($kid, $jwk['kid']);
        self::assertSame('sig', $jwk['use']);
        self::assertSame('RS256', $jwk['alg']);
        self::assertMatchesRegularExpression('/\A[A-Za-z0-9_-]+\z/', $jwk['n']);
        self::assertMatchesRegularExpression('/\A[A-Za-z0-9_-]+\z/', $jwk['e']);
        self::assertStringNotContainsString('PRIVATE', json_encode($jwk, JSON_THROW_ON_ERROR));
    }

    public function test_its_jwks_contains_every_stored_public_key(): void
    {
        $firstKid = $this->store->create();
        $secondKid = $this->store->create();

        $jwks = $this->store->jwks();

        self::assertSame(['keys'], array_keys($jwks));
        self::assertCount(2, $jwks['keys']);
        self::assertEqualsCanonicalizing([$firstKid, $secondKid], array_column($jwks['keys'], 'kid'));
        self::assertStringNotContainsString('PRIVATE', json_encode($jwks, JSON_THROW_ON_ERROR));
    }

    public function test_it_uses_a3072_bit_rsa_key_by_default(): void
    {
        $store = new EncryptedKeyStore($this->directory, new AuthenticatedTestKeyEncryptor);
        $kid = $store->create();
        $details = openssl_pkey_get_details($store->privateKey($kid));

        self::assertIsArray($details);
        self::assertSame(3072, $details['bits']);
    }

    public function test_it_rejects_a_tampered_encrypted_private_key(): void
    {
        $kid = $this->store->create();
        $path = $this->directory.'/'.$kid.'.json';
        $record = json_decode((string) file_get_contents($path), true, 512, JSON_THROW_ON_ERROR);
        $record['private_key'] = str_repeat('x', 64);
        file_put_contents($path, json_encode($record, JSON_THROW_ON_ERROR));

        $this->expectException(KeyStorageException::class);

        $this->store->privateKey($kid);
    }

    public function test_it_rejects_malformed_stored_json(): void
    {
        $kid = $this->store->create();
        file_put_contents($this->directory.'/'.$kid.'.json', '{not-json');

        $this->expectException(KeyStorageException::class);

        $this->store->publicJwk($kid);
    }

    #[DataProvider('weakKeyConsumers')]
    public function test_it_rejects_weak_restored_rsa_keys(string $consumer): void
    {
        $kid = $this->store->create();
        $path = $this->directory.'/'.$kid.'.json';
        $record = json_decode((string) file_get_contents($path), true, 512, JSON_THROW_ON_ERROR);
        $weakKey = openssl_pkey_new([
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
            'private_key_bits' => 1024,
        ]);

        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $weakKey);
        $weakPrivateKeyPem = '';
        self::assertTrue(openssl_pkey_export($weakKey, $weakPrivateKeyPem));
        $weakDetails = openssl_pkey_get_details($weakKey);
        self::assertIsArray($weakDetails);
        self::assertIsString($weakDetails['key']);

        $record['private_key'] = (new AuthenticatedTestKeyEncryptor)->encrypt($weakPrivateKeyPem);
        $record['public_key'] = $weakDetails['key'];
        file_put_contents($path, json_encode($record, JSON_THROW_ON_ERROR));

        $this->expectException(KeyStorageException::class);

        if ($consumer === 'private') {
            $this->store->privateKey($kid);
        } else {
            $this->store->publicJwk($kid);
        }
    }

    public static function weakKeyConsumers(): array
    {
        return [
            'private key loading' => ['private'],
            'public JWK export' => ['public'],
        ];
    }

    #[DataProvider('invalidKeyIds')]
    public function test_it_rejects_unknown_or_unsafe_key_ids(string $kid): void
    {
        $this->expectException(KeyStorageException::class);

        $this->store->publicJwk($kid);
    }

    public static function invalidKeyIds(): array
    {
        return [
            'empty' => [''],
            'unknown' => [str_repeat('a', 22)],
            'path traversal' => ['../key'],
            'wrong length' => [str_repeat('a', 21)],
            'invalid character' => [str_repeat('a', 21).'!'],
        ];
    }

    #[DataProvider('invalidConfigurations')]
    public function test_it_rejects_unsafe_configurations(string $directory, int $rsaBits): void
    {
        $this->expectException(KeyStorageException::class);

        new EncryptedKeyStore($directory, new AuthenticatedTestKeyEncryptor, $rsaBits);
    }

    public static function invalidConfigurations(): array
    {
        return [
            'empty directory' => ['', 2048],
            'weak rsa key' => ['/unused', 1024],
            'zero rsa key size' => ['/unused', 0],
            'oversized rsa key' => ['/unused', 16384],
        ];
    }

    public function test_it_rejects_a_symlinked_key_directory(): void
    {
        $target = $this->directory.'-target';
        $link = $this->directory.'-link';
        self::assertTrue(mkdir($target));

        try {
            if (! @symlink($target, $link)) {
                self::markTestSkipped('Directory symlink creation is unavailable on this platform.');
            }

            $store = new EncryptedKeyStore($link, new AuthenticatedTestKeyEncryptor, 2048);

            $this->expectException(KeyStorageException::class);

            $store->create();
        } finally {
            if (is_link($link)) {
                unlink($link);
            }

            if (is_dir($target)) {
                rmdir($target);
            }
        }
    }

    public function test_it_rejects_a_symlinked_key_record(): void
    {
        $kid = $this->store->create();
        $path = $this->directory.'/'.$kid.'.json';
        $externalPath = $this->directory.'-record.json';
        self::assertTrue(rename($path, $externalPath));

        try {
            if (! @symlink($externalPath, $path)) {
                self::markTestSkipped('File symlink creation is unavailable on this platform.');
            }

            $this->expectException(KeyStorageException::class);

            $this->store->publicJwk($kid);
        } finally {
            if (is_link($path)) {
                unlink($path);
            }

            if (is_file($externalPath)) {
                rename($externalPath, $path);
            }
        }
    }

    public function test_it_rejects_a_dangling_active_pointer_symlink(): void
    {
        $this->store->create();
        $path = $this->directory.'/active.json';
        $target = $this->directory.'-missing.json';
        self::assertFileDoesNotExist($target);

        try {
            if (! @symlink($target, $path)) {
                self::markTestSkipped('File symlink creation is unavailable on this platform.');
            }

            $this->expectException(KeyStorageException::class);

            $this->store->activeKeyId();
        } finally {
            if (is_link($path)) {
                unlink($path);
            }
        }
    }

    public function test_it_uses_restrictive_permissions_on_posix(): void
    {
        if (DIRECTORY_SEPARATOR === '\\') {
            self::markTestSkipped('POSIX permission bits are not available on Windows.');
        }

        $kid = $this->store->create();

        self::assertSame(0o700, fileperms($this->directory) & 0o777);
        self::assertSame(0o600, fileperms($this->directory.'/'.$kid.'.json') & 0o777);
    }

    /**
     * The Pelican Hub rejects plugin packages that call raw process and file
     * operations directly from plugin source. All filesystem mutations go
     * through Laravel's Filesystem abstraction and mutual exclusion goes
     * through Laravel's cache lock, so neither token set may reappear.
     */
    public function test_plugin_source_contains_no_prohibited_operations(): void
    {
        $prohibited = [
            'unlink',
            'chmod',
            'mkdir',
            'fwrite',
            'rename',
            'fopen',
            'fclose',
            'flock',
            'proc_open',
            'shell_exec',
            'exec',
            'passthru',
            'system',
            'pcntl_fork',
        ];

        $sourceRoot = dirname(__DIR__).'/src';
        $violations = [];

        $iterator = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($sourceRoot, FilesystemIterator::SKIP_DOTS),
        );

        /** @var SplFileInfo $file */
        foreach ($iterator as $file) {
            if (! $file->isFile() || $file->getExtension() !== 'php') {
                continue;
            }

            $contents = (string) file_get_contents($file->getPathname());

            foreach ($prohibited as $token) {
                if (preg_match('/\b'.$token.'\s*\(/', $contents) === 1) {
                    $violations[] = basename($file->getPathname()).': '.$token;
                }
            }
        }

        self::assertSame([], $violations, 'Prohibited operations found: '.implode(', ', $violations));
    }
}
