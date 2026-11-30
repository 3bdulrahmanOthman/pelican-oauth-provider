<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Entities;

use App\Models\User;
use League\OAuth2\Server\Entities\UserEntityInterface;
use LogicException;

final class UserEntity implements UserEntityInterface
{
    public function __construct(private readonly User $user) {}

    public function getIdentifier(): string
    {
        $uuid = $this->user->getAttribute('uuid');

        if (! is_string($uuid) || $uuid === '') {
            throw new LogicException('The authenticated Pelican user has no UUID.');
        }

        return $uuid;
    }
}
