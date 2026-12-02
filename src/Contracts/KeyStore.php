<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Contracts;

use OpenSSLAsymmetricKey;

/**
 * @phpstan-type KeyRecord array{version: 1, kid: string, algorithm: 'RS256', private_key: string, public_key: string, created_at: int, retired_at: int|null}
 * @phpstan-type PublicJwk array{kty: 'RSA', n: string, e: string, kid: string, use: 'sig', alg: 'RS256'}
 */
interface KeyStore
{
    public function create(): string;

    public function activeKeyId(): ?string;

    public function setActiveKeyId(string $kid, int $updatedAt): void;

    /** @return KeyRecord */
    public function record(string $kid): array;

    /** @return list<KeyRecord> */
    public function records(): array;

    public function retire(string $kid, int $retiredAt): void;

    public function delete(string $kid): void;

    /**
     * @template T
     *
     * @param  callable(): T  $operation
     * @return T
     */
    public function withExclusiveLock(callable $operation): mixed;

    public function privateKey(string $kid): OpenSSLAsymmetricKey;

    public function publicKey(string $kid): OpenSSLAsymmetricKey;

    /** @return PublicJwk */
    public function publicJwk(string $kid): array;

    /** @return array{keys: list<PublicJwk>} */
    public function jwks(): array;
}
