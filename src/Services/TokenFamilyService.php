<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Services;

use LogicException;
use PanelAuth\OAuthProvider\Models\TokenFamily;

final class TokenFamilyService
{
    public function ensure(
        string $refreshFamilyId,
        int $clientId,
        int $userId,
        ?int $authorizationCodeId = null,
    ): TokenFamily {
        $family = TokenFamily::query()->firstOrCreate(
            ['refresh_family_id' => $refreshFamilyId],
            [
                'client_id' => $clientId,
                'user_id' => $userId,
                'authorization_code_id' => $authorizationCodeId,
            ],
        );

        if ($family->client_id !== $clientId || $family->user_id !== $userId) {
            throw new LogicException('The refresh token family ownership does not match the token.');
        }

        if ($family->isRevoked()) {
            throw new LogicException('The refresh token family has been revoked.');
        }

        return $family;
    }

    public function lock(string $refreshFamilyId): ?TokenFamily
    {
        $query = TokenFamily::query()->where('refresh_family_id', $refreshFamilyId);
        $query->getQuery()->lockForUpdate();

        return $query->first();
    }

    /** @param  list<string>  $refreshFamilyIds */
    public function lockAll(array $refreshFamilyIds): void
    {
        $refreshFamilyIds = array_values(array_unique($refreshFamilyIds));
        sort($refreshFamilyIds, SORT_STRING);

        foreach ($refreshFamilyIds as $refreshFamilyId) {
            $this->lock($refreshFamilyId);
        }
    }

    public function isRevoked(string $refreshFamilyId): bool
    {
        return TokenFamily::query()
            ->where('refresh_family_id', $refreshFamilyId)
            ->whereNotNull('revoked_at')
            ->exists();
    }
}
