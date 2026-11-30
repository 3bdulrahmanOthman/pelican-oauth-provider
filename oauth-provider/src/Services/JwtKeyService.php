<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Services;

use DateTimeImmutable;
use OpenSSLAsymmetricKey;
use PanelAuth\OAuthProvider\Contracts\KeyStore;
use PanelAuth\OAuthProvider\Exceptions\KeyStorageException;

final class JwtKeyService
{
    private const MIN_RETENTION_SECONDS = 3660;

    public function __construct(
        private readonly KeyStore $store,
        private readonly int $retentionSeconds = 7200,
    ) {
        if ($retentionSeconds < self::MIN_RETENTION_SECONDS) {
            throw new KeyStorageException;
        }
    }

    public function activeKey(): SigningKey
    {
        return $this->store->withExclusiveLock(function (): SigningKey {
            return $this->loadSigningKey($this->ensureActiveKeyId());
        });
    }

    public function rotate(): string
    {
        return $this->store->withExclusiveLock(function (): string {
            $previousKid = $this->ensureActiveKeyId();
            $this->loadSigningKey($previousKid);
            $newKid = $this->store->create();
            $this->store->setActiveKeyId($newKid, time());
            $this->store->retire($previousKid, time());

            return $newKid;
        });
    }

    public function publicKey(string $kid): OpenSSLAsymmetricKey
    {
        return $this->store->publicKey($kid);
    }

    public function prune(DateTimeImmutable $now): int
    {
        return $this->store->withExclusiveLock(function () use ($now): int {
            $activeKid = $this->store->activeKeyId();

            if ($activeKid === null) {
                $unretired = array_filter(
                    $this->store->records(),
                    static fn (array $record): bool => $record['retired_at'] === null,
                );

                if ($unretired === []) {
                    return 0;
                }

                $activeKid = $this->ensureActiveKeyId();
            } else {
                $activeKid = $this->reconcileSelectedKey($activeKid);
            }

            $cutoff = $now->getTimestamp() - $this->retentionSeconds;
            $deleted = 0;

            foreach ($this->store->records() as $record) {
                if ($record['kid'] === $activeKid
                    || $record['retired_at'] === null
                    || $record['retired_at'] > $cutoff) {
                    continue;
                }

                $this->store->delete($record['kid']);
                $deleted++;
            }

            return $deleted;
        });
    }

    /** @return array{keys: list<array{kty: 'RSA', n: string, e: string, kid: string, use: 'sig', alg: 'RS256'}>} */
    public function jwks(): array
    {
        return $this->store->withExclusiveLock(function (): array {
            $this->ensureActiveKeyId();

            return $this->store->jwks();
        });
    }

    private function ensureActiveKeyId(): string
    {
        $kid = $this->store->activeKeyId();

        if ($kid !== null) {
            return $this->reconcileSelectedKey($kid);
        }

        $unretired = array_filter(
            $this->store->records(),
            static fn (array $record): bool => $record['retired_at'] === null,
        );

        if (count($unretired) > 1) {
            throw new KeyStorageException;
        }

        $kid = $unretired === [] ? $this->store->create() : array_values($unretired)[0]['kid'];
        $this->store->setActiveKeyId($kid, time());

        return $kid;
    }

    private function reconcileSelectedKey(string $kid): string
    {
        $record = $this->store->record($kid);

        if ($record['retired_at'] !== null) {
            throw new KeyStorageException;
        }

        $retiredAt = time();

        foreach ($this->store->records() as $candidate) {
            if ($candidate['kid'] === $kid || $candidate['retired_at'] !== null) {
                continue;
            }

            $this->store->retire($candidate['kid'], max($retiredAt, $candidate['created_at']));
        }

        return $kid;
    }

    private function loadSigningKey(string $kid): SigningKey
    {
        $record = $this->store->record($kid);

        if ($record['retired_at'] !== null) {
            throw new KeyStorageException;
        }

        return new SigningKey(
            $kid,
            $this->store->privateKey($kid),
            $this->store->publicKey($kid),
        );
    }
}
