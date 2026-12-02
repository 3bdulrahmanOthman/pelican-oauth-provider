<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Repositories;

use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\DB;
use League\OAuth2\Server\Entities\RefreshTokenEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Exception\UniqueTokenIdentifierConstraintViolationException;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use LogicException;
use PanelAuth\OAuthProvider\Entities\RefreshTokenEntity;
use PanelAuth\OAuthProvider\Models\OAuthClient;
use PanelAuth\OAuthProvider\Models\RefreshToken;
use PanelAuth\OAuthProvider\Services\OAuthContext;
use PanelAuth\OAuthProvider\Services\TokenFamilyService;

final class RefreshTokenRepository implements RefreshTokenRepositoryInterface
{
    public function __construct(
        private readonly OAuthContext $context,
        private readonly TokenFamilyService $tokenFamilies,
    ) {}

    public function getNewRefreshToken(): RefreshTokenEntityInterface
    {
        return new RefreshTokenEntity;
    }

    public function persistNewRefreshToken(RefreshTokenEntityInterface $refreshTokenEntity): void
    {
        $accessToken = $refreshTokenEntity->getAccessToken();
        $client = OAuthClient::usable()
            ->where('client_id', $accessToken->getClient()->getIdentifier())
            ->first();

        if ($client === null) {
            throw new LogicException('The refresh token client is not available.');
        }

        $userIdentifier = $accessToken->getUserIdentifier()
            ?? throw new LogicException('Refresh tokens require a Pelican user.');
        $userId = $this->findUserId($userIdentifier);
        $refreshFamilyId = $this->context->requireRefreshFamilyId();
        $this->tokenFamilies->ensure(
            $refreshFamilyId,
            $client->id,
            $userId,
            $this->context->authorizationCodeId(),
        );

        try {
            DB::transaction(fn (): RefreshToken => RefreshToken::query()->create([
                'token' => $refreshTokenEntity->getIdentifier(),
                'client_id' => $client->id,
                'user_id' => $userId,
                'refresh_family_id' => $refreshFamilyId,
                'scopes' => array_map(
                    static fn (ScopeEntityInterface $scope): string => $scope->getIdentifier(),
                    $accessToken->getScopes(),
                ),
                'expires_at' => $refreshTokenEntity->getExpiryDateTime(),
            ]));
        } catch (UniqueConstraintViolationException) {
            throw UniqueTokenIdentifierConstraintViolationException::create();
        }
    }

    public function revokeRefreshToken(string $tokenId): void
    {
        $refreshToken = $this->findByTokenId($tokenId);

        if ($refreshToken === null) {
            throw OAuthServerException::invalidRefreshToken();
        }

        if ($this->tokenFamilies->isRevoked($refreshToken->refresh_family_id)) {
            $this->context->queueRefreshFamilyRevocation($refreshToken->refresh_family_id);
            $refreshToken->refresh();

            throw OAuthServerException::invalidRefreshToken();
        }

        $rotated = $refreshToken->newQuery()
            ->whereKey($refreshToken->getKey())
            ->whereNull('rotated_at')
            ->whereNull('revoked_at')
            ->where('expires_at', '>', Date::now())
            ->update(['rotated_at' => Date::now()]);

        if ($rotated !== 1) {
            $this->context->queueRefreshFamilyRevocation($refreshToken->refresh_family_id);
            $refreshToken->refresh();

            throw OAuthServerException::invalidRefreshToken();
        }

        $refreshToken->setAttribute('rotated_at', Date::now());
        $refreshToken->syncOriginalAttribute('rotated_at');
    }

    public function isRefreshTokenRevoked(string $tokenId): bool
    {
        $refreshToken = $this->findByTokenId($tokenId);

        if ($refreshToken === null) {
            return true;
        }

        if ($this->tokenFamilies->isRevoked($refreshToken->refresh_family_id)) {
            $this->context->queueRefreshFamilyRevocation($refreshToken->refresh_family_id);

            return true;
        }

        if ($refreshToken->isRotated() || $refreshToken->isRevoked()) {
            $this->context->queueRefreshFamilyRevocation($refreshToken->refresh_family_id);

            return true;
        }

        if (! $refreshToken->isUsable()) {
            return true;
        }

        $this->context->setValidatedRefreshToken($refreshToken->id, $refreshToken->refresh_family_id);

        return false;
    }

    private function findByTokenId(string $tokenId): ?RefreshToken
    {
        $tokenHash = hash('sha256', $tokenId);
        $metadata = RefreshToken::query()->where('token_hash', $tokenHash)->first();

        if ($metadata === null) {
            return null;
        }

        $refreshFamilyId = $metadata->refresh_family_id;
        $family = $this->tokenFamilies->lock($refreshFamilyId);

        if ($family === null
            || $family->client_id !== $metadata->client_id
            || $family->user_id !== $metadata->user_id) {
            $this->context->queueRefreshFamilyRevocation($refreshFamilyId);

            return null;
        }

        $query = RefreshToken::query()->where('token_hash', $tokenHash);
        $query->getQuery()->lockForUpdate();
        $refreshToken = $query->first();

        if ($refreshToken === null
            || $refreshToken->refresh_family_id !== $refreshFamilyId
            || $refreshToken->client_id !== $family->client_id
            || $refreshToken->user_id !== $family->user_id) {
            $this->context->queueRefreshFamilyRevocation($refreshFamilyId);

            return null;
        }

        return $refreshToken;
    }

    private function findUserId(string $userIdentifier): int
    {
        $userId = DB::table('users')->where('uuid', $userIdentifier)->value('id');
        $validatedUserId = filter_var($userId, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);

        if ($validatedUserId === false) {
            throw new LogicException('The refresh token user does not exist.');
        }

        return $validatedUserId;
    }
}
