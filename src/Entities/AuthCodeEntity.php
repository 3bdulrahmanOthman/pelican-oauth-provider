<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Entities;

use DateTimeImmutable;
use InvalidArgumentException;
use League\OAuth2\Server\Entities\AuthCodeEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use LogicException;

final class AuthCodeEntity implements AuthCodeEntityInterface
{
    /** @var non-empty-string|null */
    private ?string $identifier = null;

    private ?ClientEntityInterface $client = null;

    /** @var non-empty-string|null */
    private ?string $userIdentifier = null;

    private ?string $redirectUri = null;

    private ?DateTimeImmutable $expiryDateTime = null;

    /** @var list<ScopeEntityInterface> */
    private array $scopes = [];

    public function getIdentifier(): string
    {
        return $this->identifier ?? throw new LogicException('The authorization code identifier has not been set.');
    }

    public function setIdentifier(string $identifier): void
    {
        $this->identifier = $this->validateNonEmptyString($identifier, 'Authorization code identifiers cannot be empty.');
    }

    public function getExpiryDateTime(): DateTimeImmutable
    {
        return $this->expiryDateTime ?? throw new LogicException('The authorization code expiry has not been set.');
    }

    public function setExpiryDateTime(DateTimeImmutable $dateTime): void
    {
        $this->expiryDateTime = $dateTime;
    }

    public function setUserIdentifier(string $identifier): void
    {
        $this->userIdentifier = $this->validateNonEmptyString($identifier, 'User identifiers cannot be empty.');
    }

    public function getUserIdentifier(): ?string
    {
        return $this->userIdentifier;
    }

    public function getClient(): ClientEntityInterface
    {
        return $this->client ?? throw new LogicException('The authorization code client has not been set.');
    }

    public function setClient(ClientEntityInterface $client): void
    {
        $this->client = $client;
    }

    public function addScope(ScopeEntityInterface $scope): void
    {
        $this->scopes[] = $scope;
    }

    /** @return list<ScopeEntityInterface> */
    public function getScopes(): array
    {
        return $this->scopes;
    }

    public function getRedirectUri(): ?string
    {
        return $this->redirectUri;
    }

    public function setRedirectUri(string $uri): void
    {
        $this->redirectUri = $uri;
    }

    /** @return non-empty-string */
    private function validateNonEmptyString(string $value, string $message): string
    {
        if ($value === '') {
            throw new InvalidArgumentException($message);
        }

        return $value;
    }
}
