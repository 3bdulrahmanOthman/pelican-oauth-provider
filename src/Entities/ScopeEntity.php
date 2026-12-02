<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Entities;

use InvalidArgumentException;
use League\OAuth2\Server\Entities\ScopeEntityInterface;

final class ScopeEntity implements ScopeEntityInterface
{
    /** @var non-empty-string */
    private readonly string $identifier;

    public function __construct(string $identifier)
    {
        if ($identifier === '') {
            throw new InvalidArgumentException('Scope identifiers cannot be empty.');
        }

        $this->identifier = $identifier;
    }

    public function getIdentifier(): string
    {
        return $this->identifier;
    }

    public function jsonSerialize(): string
    {
        return $this->identifier;
    }
}
