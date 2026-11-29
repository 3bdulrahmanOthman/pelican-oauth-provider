<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Services;

use DateTimeImmutable;
use Illuminate\Support\Str;
use LogicException;

final class OAuthContext
{
    private ?int $authorizationCodeId = null;

    private ?string $authorizationNonce = null;

    private ?DateTimeImmutable $authenticatedAt = null;

    private ?int $refreshTokenId = null;

    private ?string $refreshFamilyId = null;

    /** @var list<string> */
    private array $pendingRefreshFamilies = [];

    /** @var list<int> */
    private array $pendingAuthorizationCodes = [];

    public function setAuthorizationRequestMetadata(?string $nonce, DateTimeImmutable $authenticatedAt): void
    {
        $this->authorizationNonce = $nonce;
        $this->authenticatedAt = $authenticatedAt;
    }

    public function setValidatedAuthorizationCode(
        int $authorizationCodeId,
        ?string $nonce,
        DateTimeImmutable $authenticatedAt,
    ): string {
        $this->authorizationCodeId = $authorizationCodeId;
        $this->authorizationNonce = $nonce;
        $this->authenticatedAt = $authenticatedAt;
        $this->refreshTokenId = null;
        $this->refreshFamilyId ??= (string) Str::uuid();

        return $this->refreshFamilyId;
    }

    public function setValidatedRefreshToken(int $refreshTokenId, string $refreshFamilyId): void
    {
        $this->refreshTokenId = $refreshTokenId;
        $this->refreshFamilyId = $refreshFamilyId;
        $this->authorizationCodeId = null;
        $this->authorizationNonce = null;
        $this->authenticatedAt = null;
    }

    public function authorizationCodeId(): ?int
    {
        return $this->authorizationCodeId;
    }

    public function authorizationNonce(): ?string
    {
        return $this->authorizationNonce;
    }

    public function authenticatedAt(): ?DateTimeImmutable
    {
        return $this->authenticatedAt;
    }

    public function refreshTokenId(): ?int
    {
        return $this->refreshTokenId;
    }

    public function requireRefreshFamilyId(): string
    {
        return $this->refreshFamilyId ?? throw new LogicException('No validated refresh token family is available.');
    }

    public function queueRefreshFamilyRevocation(string $refreshFamilyId): void
    {
        if (! in_array($refreshFamilyId, $this->pendingRefreshFamilies, true)) {
            $this->pendingRefreshFamilies[] = $refreshFamilyId;
        }
    }

    public function queueAuthorizationCodeRevocation(int $authorizationCodeId): void
    {
        if (! in_array($authorizationCodeId, $this->pendingAuthorizationCodes, true)) {
            $this->pendingAuthorizationCodes[] = $authorizationCodeId;
        }
    }

    /** @return list<string> */
    public function pendingRefreshFamilies(): array
    {
        return $this->pendingRefreshFamilies;
    }

    /** @return list<int> */
    public function pendingAuthorizationCodes(): array
    {
        return $this->pendingAuthorizationCodes;
    }

    public function reset(): void
    {
        $this->authorizationCodeId = null;
        $this->authorizationNonce = null;
        $this->authenticatedAt = null;
        $this->refreshTokenId = null;
        $this->refreshFamilyId = null;
        $this->pendingRefreshFamilies = [];
        $this->pendingAuthorizationCodes = [];
    }
}
