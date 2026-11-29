<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Support;

use LogicException;
use OpenSSLAsymmetricKey;
use PanelAuth\OAuthProvider\Contracts\KeyStore;
use PanelAuth\OAuthProvider\Exceptions\KeyStorageException;

/** @phpstan-import-type KeyRecord from KeyStore */
/** @phpstan-import-type PublicJwk from KeyStore */
final class FaultInjectingKeyStore implements KeyStore
{
    private ?string $failOperation = null;

    private bool $lockHeld = false;

    public function __construct(private readonly KeyStore $store) {}

    public function failOn(?string $operation): void
    {
        $this->failOperation = $operation;
    }

    public function lockHeld(): bool
    {
        return $this->lockHeld;
    }

    public function create(): string
    {
        $this->failIf('create');

        return $this->store->create();
    }

    public function activeKeyId(): ?string
    {
        $this->failIf('activeKeyId');

        return $this->store->activeKeyId();
    }

    public function setActiveKeyId(string $kid, int $updatedAt): void
    {
        $this->failIf('setActiveKeyId');

        $this->store->setActiveKeyId($kid, $updatedAt);
    }

    /** @return KeyRecord */
    public function record(string $kid): array
    {
        $this->failIf('record');

        return $this->store->record($kid);
    }

    /** @return list<KeyRecord> */
    public function records(): array
    {
        $this->failIf('records');

        return $this->store->records();
    }

    public function retire(string $kid, int $retiredAt): void
    {
        $this->failIf('retire');

        $this->store->retire($kid, $retiredAt);
    }

    public function delete(string $kid): void
    {
        $this->failIf('delete');

        $this->store->delete($kid);
    }

    /**
     * @template T
     *
     * @param  callable(): T  $operation
     * @return T
     */
    public function withExclusiveLock(callable $operation): mixed
    {
        if ($this->lockHeld) {
            throw new LogicException('The fault-injecting key store does not support nested locks.');
        }

        $this->lockHeld = true;

        try {
            return $operation();
        } finally {
            $this->lockHeld = false;
        }
    }

    public function privateKey(string $kid): OpenSSLAsymmetricKey
    {
        $this->failIf('privateKey');

        return $this->store->privateKey($kid);
    }

    public function publicKey(string $kid): OpenSSLAsymmetricKey
    {
        $this->failIf('publicKey');

        return $this->store->publicKey($kid);
    }

    /** @return PublicJwk */
    public function publicJwk(string $kid): array
    {
        $this->failIf('publicJwk');

        return $this->store->publicJwk($kid);
    }

    /** @return array{keys: list<PublicJwk>} */
    public function jwks(): array
    {
        if (! $this->lockHeld) {
            throw new LogicException('JWKS export requires the exclusive key-store lock.');
        }

        $this->failIf('jwks');

        return $this->store->jwks();
    }

    private function failIf(string $operation): void
    {
        if ($this->failOperation === $operation) {
            throw new KeyStorageException;
        }
    }
}
