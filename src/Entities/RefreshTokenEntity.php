<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Entities;

use DateTimeImmutable;
use InvalidArgumentException;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\RefreshTokenEntityInterface;
use LogicException;

final class RefreshTokenEntity implements RefreshTokenEntityInterface
{
    /** @var non-empty-string|null */
    private ?string $identifier = null;

    private ?DateTimeImmutable $expiryDateTime = null;

    private ?AccessTokenEntityInterface $accessToken = null;

    public function getIdentifier(): string
    {
        return $this->identifier ?? throw new LogicException('The refresh token identifier has not been set.');
    }

    public function setIdentifier(string $identifier): void
    {
        $this->identifier = $this->validateNonEmptyString($identifier, 'Refresh token identifiers cannot be empty.');
    }

    public function getExpiryDateTime(): DateTimeImmutable
    {
        return $this->expiryDateTime ?? throw new LogicException('The refresh token expiry has not been set.');
    }

    public function setExpiryDateTime(DateTimeImmutable $dateTime): void
    {
        $this->expiryDateTime = $dateTime;
    }

    public function setAccessToken(AccessTokenEntityInterface $accessToken): void
    {
        $this->accessToken = $accessToken;
    }

    public function getAccessToken(): AccessTokenEntityInterface
    {
        return $this->accessToken ?? throw new LogicException('The refresh token access token has not been set.');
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
