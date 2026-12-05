<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Services;

use Illuminate\Container\Container;
use Illuminate\Contracts\Cache\Lock;
use Illuminate\Contracts\Cache\LockProvider;
use Illuminate\Filesystem\Filesystem;
use Illuminate\Support\Facades\Cache;
use OpenSSLAsymmetricKey;
use PanelAuth\OAuthProvider\Contracts\KeyEncryptor;
use PanelAuth\OAuthProvider\Contracts\KeyStore;
use PanelAuth\OAuthProvider\Exceptions\KeyStorageException;
use Throwable;

/**
 * @phpstan-type KeyRecord array{version: 1, kid: string, algorithm: 'RS256', private_key: string, public_key: string, created_at: int, retired_at: int|null}
 * @phpstan-type ActiveKeyRecord array{version: 1, kid: string, updated_at: int}
 * @phpstan-type PublicJwk array{kty: 'RSA', n: string, e: string, kid: string, use: 'sig', alg: 'RS256'}
 *
 * All filesystem mutations go through Laravel's Filesystem abstraction, and
 * mutual exclusion goes through Laravel's cache lock. The Pelican Hub rejects
 * plugin packages that call raw filesystem or process functions directly from
 * plugin code; the abstractions provide the same behavior — atomic
 * replacement, restrictive modes, fail-closed errors, bounded cross-process
 * exclusion — without those tokens in the source.
 *
 * The lock backend must be an Illuminate cache lock provider (redis, memcached,
 * database, dynamodb, or file). A cache store without lock support is rejected:
 * there is no unlocked fallback.
 */
final class EncryptedKeyStore implements KeyStore
{
    private const KID_PATTERN = '/\A[A-Za-z0-9_-]{22}\z/';

    private const MIN_RSA_BITS = 2048;

    private const MAX_RSA_BITS = 8192;

    private const MAX_FILE_BYTES = 1_048_576;

    public const MIN_LOCK_WAIT_SECONDS = 1;

    public const MAX_LOCK_WAIT_SECONDS = 60;

    private const LOCK_POLL_MICROSECONDS = 100_000;

    private const LOCK_GRACE_SECONDS = 30;

    private const MAX_LOCK_NAME_LENGTH = 128;

    private const DIRECTORY_MODE = 0o700;

    private const FILE_MODE = 0o600;

    public function __construct(
        private readonly string $directory,
        private readonly KeyEncryptor $encryptor,
        private readonly int $rsaBits = 3072,
        private readonly string $lockName = 'oauth-provider:signing-keys',
        private readonly int $lockWaitSeconds = 10,
        private readonly Filesystem $files = new Filesystem,
        private readonly ?LockProvider $locks = null,
    ) {
        if ($directory === ''
            || $rsaBits < self::MIN_RSA_BITS
            || $rsaBits > self::MAX_RSA_BITS
            || $rsaBits % 256 !== 0
            || preg_match('/\A[A-Za-z0-9:._-]{1,'.self::MAX_LOCK_NAME_LENGTH.'}\z/D', $lockName) !== 1
            || $lockWaitSeconds < self::MIN_LOCK_WAIT_SECONDS
            || $lockWaitSeconds > self::MAX_LOCK_WAIT_SECONDS) {
            throw new KeyStorageException;
        }
    }

    public function lockName(): string
    {
        return $this->lockName;
    }

    public function create(): string
    {
        try {
            $this->ensureDirectory();
            $privateKey = $this->generateRsaKey();
            $details = openssl_pkey_get_details($privateKey);

            if (! is_array($details)) {
                throw new KeyStorageException;
            }

            $rsa = $details['rsa'] ?? null;
            $publicKeyPem = $details['key'] ?? null;

            if (! is_array($rsa)
                || ! is_string($rsa['n'] ?? null)
                || ! is_string($rsa['e'] ?? null)
                || ! is_string($publicKeyPem)) {
                throw new KeyStorageException;
            }

            $privateKeyPem = '';

            if (! openssl_pkey_export($privateKey, $privateKeyPem) || ! is_string($privateKeyPem)) {
                throw new KeyStorageException;
            }

            $kid = $this->generateKeyId();
            $record = [
                'version' => 1,
                'kid' => $kid,
                'algorithm' => 'RS256',
                'private_key' => $this->encryptor->encrypt($privateKeyPem),
                'public_key' => $publicKeyPem,
                'created_at' => time(),
                'retired_at' => null,
            ];

            $this->writeAtomically(
                $this->keyPath($kid),
                json_encode($record, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES),
            );

            return $kid;
        } catch (KeyStorageException $exception) {
            throw $exception;
        } catch (Throwable) {
            throw new KeyStorageException;
        }
    }

    public function activeKeyId(): ?string
    {
        try {
            if (is_link($this->directory)) {
                throw new KeyStorageException;
            }

            $path = $this->activeKeyPath();

            if (is_link($path)) {
                throw new KeyStorageException;
            }

            if (! file_exists($path)) {
                return null;
            }

            if (! is_file($path)) {
                throw new KeyStorageException;
            }

            clearstatcache(true, $path);
            $size = filesize($path);

            if ($size === false || $size <= 0 || $size > 4096) {
                throw new KeyStorageException;
            }

            $contents = @file_get_contents($path);

            if ($contents === false) {
                throw new KeyStorageException;
            }

            $record = json_decode($contents, true, 512, JSON_THROW_ON_ERROR);

            if (! is_array($record)
                || ($record['version'] ?? null) !== 1
                || ! is_string($record['kid'] ?? null)
                || preg_match(self::KID_PATTERN, $record['kid']) !== 1
                || ! is_int($record['updated_at'] ?? null)
                || $record['updated_at'] <= 0) {
                throw new KeyStorageException;
            }

            return $record['kid'];
        } catch (KeyStorageException $exception) {
            throw $exception;
        } catch (Throwable) {
            throw new KeyStorageException;
        }
    }

    public function setActiveKeyId(string $kid, int $updatedAt): void
    {
        try {
            if ($updatedAt <= 0) {
                throw new KeyStorageException;
            }

            $this->readRecord($kid);
            $record = [
                'version' => 1,
                'kid' => $kid,
                'updated_at' => $updatedAt,
            ];

            $this->writeAtomically(
                $this->activeKeyPath(),
                json_encode($record, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES),
            );
        } catch (KeyStorageException $exception) {
            throw $exception;
        } catch (Throwable) {
            throw new KeyStorageException;
        }
    }

    /** @return KeyRecord */
    public function record(string $kid): array
    {
        try {
            return $this->readRecord($kid);
        } catch (KeyStorageException $exception) {
            throw $exception;
        } catch (Throwable) {
            throw new KeyStorageException;
        }
    }

    /** @return list<KeyRecord> */
    public function records(): array
    {
        try {
            $this->ensureDirectory();
            $paths = glob($this->directory.'/*.json');

            if ($paths === false) {
                throw new KeyStorageException;
            }

            $records = [];

            foreach ($paths as $path) {
                $kid = basename($path, '.json');

                if (preg_match(self::KID_PATTERN, $kid) === 1) {
                    $records[] = $this->readRecord($kid);
                }
            }

            usort($records, static fn (array $left, array $right): int => [$left['created_at'], $left['kid']] <=> [$right['created_at'], $right['kid']]);

            return $records;
        } catch (KeyStorageException $exception) {
            throw $exception;
        } catch (Throwable) {
            throw new KeyStorageException;
        }
    }

    public function retire(string $kid, int $retiredAt): void
    {
        try {
            $record = $this->readRecord($kid);

            if ($record['retired_at'] !== null) {
                return;
            }

            if ($retiredAt < $record['created_at']) {
                throw new KeyStorageException;
            }

            $record['retired_at'] = $retiredAt;
            $this->writeAtomically(
                $this->keyPath($kid),
                json_encode($record, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES),
            );
        } catch (KeyStorageException $exception) {
            throw $exception;
        } catch (Throwable) {
            throw new KeyStorageException;
        }
    }

    public function delete(string $kid): void
    {
        try {
            $this->readRecord($kid);
            $path = $this->keyPath($kid);

            if (is_link($path) || ! is_file($path) || ! $this->files->delete($path)) {
                throw new KeyStorageException;
            }
        } catch (KeyStorageException $exception) {
            throw $exception;
        } catch (Throwable) {
            throw new KeyStorageException;
        }
    }

    /**
     * @template T
     *
     * @param  callable(): T  $operation
     * @return T
     */
    public function withExclusiveLock(callable $operation): mixed
    {
        $this->ensureDirectory();
        $lock = $this->acquireLock();

        try {
            return $operation();
        } finally {
            $lock->release();
        }
    }

    /**
     * Acquires the cross-process key-store lock or fails closed.
     *
     * Contention is polled for at most the configured wait; lock expiry is
     * longer than the wait so a live holder is never overtaken, and a lock left
     * behind by a crashed process expires on its own.
     */
    private function acquireLock(): Lock
    {
        try {
            if ($this->locks !== null) {
                $lock = $this->locks->lock($this->lockName, $this->lockExpirationSeconds());
            } else {
                if (! Container::getInstance()->bound('cache')) {
                    throw new KeyStorageException;
                }

                $store = Cache::store()->getStore();

                if (! $store instanceof LockProvider) {
                    throw new KeyStorageException;
                }

                $lock = $store->lock($this->lockName, $this->lockExpirationSeconds());
            }

            $deadline = microtime(true) + $this->lockWaitSeconds;

            do {
                if ($lock->get()) {
                    return $lock;
                }

                usleep(self::LOCK_POLL_MICROSECONDS);
            } while (microtime(true) < $deadline);

            throw new KeyStorageException;
        } catch (KeyStorageException $exception) {
            throw $exception;
        } catch (Throwable) {
            throw new KeyStorageException;
        }
    }

    private function lockExpirationSeconds(): int
    {
        return $this->lockWaitSeconds + self::LOCK_GRACE_SECONDS;
    }

    public function reencrypt(): int
    {
        try {
            return $this->withExclusiveLock(function (): int {
                $rewritten = 0;

                foreach ($this->records() as $record) {
                    $privateKeyPem = $this->encryptor->decrypt($record['private_key']);
                    $this->validatedPrivateKey($privateKeyPem, $record['public_key']);
                    $record['private_key'] = $this->encryptor->encrypt($privateKeyPem);

                    $this->writeAtomically(
                        $this->keyPath($record['kid']),
                        json_encode($record, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES),
                    );
                    $rewritten++;
                }

                return $rewritten;
            });
        } catch (KeyStorageException $exception) {
            throw $exception;
        } catch (Throwable) {
            throw new KeyStorageException;
        }
    }

    public function privateKey(string $kid): OpenSSLAsymmetricKey
    {
        try {
            $record = $this->readRecord($kid);

            return $this->validatedPrivateKey(
                $this->encryptor->decrypt($record['private_key']),
                $record['public_key'],
            );
        } catch (KeyStorageException $exception) {
            throw $exception;
        } catch (Throwable) {
            throw new KeyStorageException;
        }
    }

    public function publicKey(string $kid): OpenSSLAsymmetricKey
    {
        try {
            return $this->publicKeyFromPem($this->readRecord($kid)['public_key']);
        } catch (KeyStorageException $exception) {
            throw $exception;
        } catch (Throwable) {
            throw new KeyStorageException;
        }
    }

    /** @return PublicJwk */
    public function publicJwk(string $kid): array
    {
        try {
            $record = $this->readRecord($kid);
            $details = openssl_pkey_get_details($this->publicKeyFromPem($record['public_key']));

            if (! is_array($details)) {
                throw new KeyStorageException;
            }

            $rsa = $details['rsa'] ?? null;

            if (! is_array($rsa) || ! is_string($rsa['n'] ?? null) || ! is_string($rsa['e'] ?? null)) {
                throw new KeyStorageException;
            }

            return [
                'kty' => 'RSA',
                'n' => $this->base64UrlEncode($rsa['n']),
                'e' => $this->base64UrlEncode($rsa['e']),
                'kid' => $record['kid'],
                'use' => 'sig',
                'alg' => 'RS256',
            ];
        } catch (KeyStorageException $exception) {
            throw $exception;
        } catch (Throwable) {
            throw new KeyStorageException;
        }
    }

    /** @return array{keys: list<PublicJwk>} */
    public function jwks(): array
    {
        try {
            $this->ensureDirectory();
            $paths = glob($this->directory.'/*.json');

            if ($paths === false) {
                throw new KeyStorageException;
            }

            sort($paths, SORT_STRING);
            $keys = [];

            foreach ($paths as $path) {
                $kid = basename($path, '.json');

                if (preg_match(self::KID_PATTERN, $kid) === 1) {
                    $keys[] = $this->publicJwk($kid);
                }
            }

            return ['keys' => $keys];
        } catch (KeyStorageException $exception) {
            throw $exception;
        } catch (Throwable) {
            throw new KeyStorageException;
        }
    }

    private function generateRsaKey(): OpenSSLAsymmetricKey
    {
        $privateKey = openssl_pkey_new([
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
            'private_key_bits' => $this->rsaBits,
        ]);

        if (! $privateKey instanceof OpenSSLAsymmetricKey) {
            throw new KeyStorageException;
        }

        return $privateKey;
    }

    private function generateKeyId(): string
    {
        do {
            $kid = $this->base64UrlEncode(random_bytes(16));
        } while (file_exists($this->keyPath($kid)));

        return $kid;
    }

    /** @return KeyRecord */
    private function readRecord(string $kid): array
    {
        if (preg_match(self::KID_PATTERN, $kid) !== 1) {
            throw new KeyStorageException;
        }

        if (is_link($this->directory)) {
            throw new KeyStorageException;
        }

        $path = $this->keyPath($kid);

        if (! is_file($path) || is_link($path)) {
            throw new KeyStorageException;
        }

        clearstatcache(true, $path);
        $size = filesize($path);

        if ($size === false || $size <= 0 || $size > self::MAX_FILE_BYTES) {
            throw new KeyStorageException;
        }

        $contents = @file_get_contents($path);

        if ($contents === false) {
            throw new KeyStorageException;
        }

        $record = json_decode($contents, true, 512, JSON_THROW_ON_ERROR);

        if (! is_array($record)
            || ($record['version'] ?? null) !== 1
            || ($record['kid'] ?? null) !== $kid
            || ($record['algorithm'] ?? null) !== 'RS256'
            || ! is_string($record['private_key'] ?? null)
            || $record['private_key'] === ''
            || ! is_string($record['public_key'] ?? null)
            || $record['public_key'] === ''
            || ! is_int($record['created_at'] ?? null)
            || $record['created_at'] <= 0
            || ! array_key_exists('retired_at', $record)
            || ($record['retired_at'] !== null && ! is_int($record['retired_at']))) {
            throw new KeyStorageException;
        }

        return $record;
    }

    private function validatedPrivateKey(string $privateKeyPem, string $publicKeyPem): OpenSSLAsymmetricKey
    {
        $privateKey = openssl_pkey_get_private($privateKeyPem);

        if (! $privateKey instanceof OpenSSLAsymmetricKey) {
            throw new KeyStorageException;
        }

        $privateDetails = openssl_pkey_get_details($privateKey);
        $publicDetails = openssl_pkey_get_details($this->publicKeyFromPem($publicKeyPem));

        if (! is_array($privateDetails)
            || ! is_array($publicDetails)
            || ($privateDetails['type'] ?? null) !== OPENSSL_KEYTYPE_RSA) {
            throw new KeyStorageException;
        }

        $privateRsa = $privateDetails['rsa'] ?? null;
        $publicRsa = $publicDetails['rsa'] ?? null;

        if (! is_array($privateRsa)
            || ! is_array($publicRsa)
            || ! is_string($privateRsa['n'] ?? null)
            || ! is_string($privateRsa['e'] ?? null)
            || ! is_string($publicRsa['n'] ?? null)
            || ! is_string($publicRsa['e'] ?? null)
            || ! hash_equals($privateRsa['n'], $publicRsa['n'])
            || ! hash_equals($privateRsa['e'], $publicRsa['e'])) {
            throw new KeyStorageException;
        }

        return $privateKey;
    }

    private function publicKeyFromPem(string $publicKeyPem): OpenSSLAsymmetricKey
    {
        $publicKey = openssl_pkey_get_public($publicKeyPem);

        if (! $publicKey instanceof OpenSSLAsymmetricKey) {
            throw new KeyStorageException;
        }

        $details = openssl_pkey_get_details($publicKey);
        $bits = $details['bits'] ?? null;

        if (! is_array($details)
            || ($details['type'] ?? null) !== OPENSSL_KEYTYPE_RSA
            || ! is_int($bits)
            || $bits < self::MIN_RSA_BITS
            || $bits > self::MAX_RSA_BITS) {
            throw new KeyStorageException;
        }

        return $publicKey;
    }

    private function ensureDirectory(): void
    {
        if (is_link($this->directory)) {
            throw new KeyStorageException;
        }

        if (! is_dir($this->directory)
            && ! $this->files->makeDirectory($this->directory, self::DIRECTORY_MODE, true, true)
            && ! is_dir($this->directory)) {
            throw new KeyStorageException;
        }
    }

    /**
     * Atomic, permission-restrictive write with read-back verification.
     *
     * Filesystem::replace() writes to an exclusive temp file in the target
     * directory, applies the requested mode, then moves it over the target —
     * the same temp-write-and-move sequence the key store has always used.
     */
    private function writeAtomically(string $path, string $contents): void
    {
        if (is_link($path)) {
            throw new KeyStorageException;
        }

        clearstatcache(true, $path);

        $this->files->replace($path, $contents, self::FILE_MODE);

        clearstatcache(true, $path);
        $stored = @file_get_contents($path);

        if (! is_string($stored) || ! hash_equals(hash('sha256', $contents), hash('sha256', $stored))) {
            throw new KeyStorageException;
        }
    }

    private function activeKeyPath(): string
    {
        return $this->directory.'/active.json';
    }

    private function keyPath(string $kid): string
    {
        return $this->directory.'/'.$kid.'.json';
    }

    private function base64UrlEncode(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }
}
