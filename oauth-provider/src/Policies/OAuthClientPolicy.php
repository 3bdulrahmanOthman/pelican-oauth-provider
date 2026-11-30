<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Policies;

use App\Models\User;
use PanelAuth\OAuthProvider\Models\OAuthClient;

final class OAuthClientPolicy
{
    public function viewAny(User $user): bool
    {
        return $user->can('viewList oauthClient');
    }

    public function view(User $user, OAuthClient $client): bool
    {
        return $user->can('view oauthClient');
    }

    public function create(User $user): bool
    {
        return $user->can('create oauthClient');
    }

    public function update(User $user, OAuthClient $client): bool
    {
        return $user->can('update oauthClient');
    }

    public function delete(User $user, OAuthClient $client): bool
    {
        return $user->can('delete oauthClient');
    }

    public function deleteAny(User $user): bool
    {
        return $user->can('delete oauthClient');
    }

    public function rotateSecret(User $user, OAuthClient $client): bool
    {
        return $user->can('update oauthClient');
    }
}
