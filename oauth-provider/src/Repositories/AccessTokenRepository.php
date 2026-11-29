<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Repositories;

use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\DB;
use InvalidArgumentException;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Exception\UniqueTokenIdentifierConstraintViolationException;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use LogicException;
use PanelAuth\OAuthProvider\Entities\AccessTokenEntity;
use PanelAuth\OAuthProvider\Exceptions\KeyStorageException;
use PanelAuth\OAuthProvider\Models\AccessToken;
use PanelAuth\OAuthProvider\Models\OAuthClient;
use PanelAuth\OAuthProvider\Services\JwtKeyService;
use PanelAuth\OAuthProvider\Services\OAuthContext;
use PanelAuth\OAuthProvider\Services\TokenFamilyService;

final class AccessTokenRepository implements AccessTokenRepositoryInterface
{
    public function __construct(
        private readonly OAuthContext $context,
        private readonly string $issuer,
        private readonly TokenFamilyService $tokenFamilies,
        private readonly JwtKeyService $keyService,
    ) {}

    public function getNewToken(
        ClientEntityInterface $clientEntity,
        array $scopes,
        ?string $userIdentifier = null,
    ): AccessTokenEntityInterface {
        $key = $this->keyService->activeKey();

        if (! openssl_pkey_export($key->privateKey, $privateKeyPem)
            || ! is_string($privateKeyPem)
            || $privateKeyPem === '') {
            throw new KeyStorageException;
        }

        $accessToken = new AccessTokenEntity($this->issuer, $key->kid);
        $accessToken->setPrivateKey(new CryptKey($privateKeyPem, null, false));
        $accessToken->setClient($clientEntity);

        if ($userIdentifier !== null) {
            if ($userIdentifier === '') {
                throw new InvalidArgumentException('User identifiers cannot be empty.');
            }

            $accessToken->setUserIdentifier($userIdentifier);
        }

        foreach ($scopes as $scope) {
            $accessToken->addScope($scope);
        }

        return $accessToken;
    }

    public function persistNewAccessToken(AccessTokenEntityInterface $accessTokenEntity): void
    {
        $client = OAuthClient::usable()
            ->where('client_id', $accessTokenEntity->getClient()->getIdentifier())
            ->first();

        if ($client === null) {
            throw new LogicException('The access token client is not available.');
        }

        $userIdentifier = $accessTokenEntity->getUserIdentifier()
            ?? throw new LogicException('Access tokens require a Pelican user.');
        $userId = $this->findUserId($userIdentifier);
        $refreshFamilyId = $this->context->requireRefreshFamilyId();
        $this->tokenFamilies->ensure(
            $refreshFamilyId,
            $client->id,
            $userId,
            $this->context->authorizationCodeId(),
        );

        try {
            DB::transaction(fn (): AccessToken => AccessToken::query()->create([
                'jti' => $accessTokenEntity->getIdentifier(),
                'client_id' => $client->id,
                'user_id' => $userId,
                'authorization_code_id' => $this->context->authorizationCodeId(),
                'refresh_family_id' => $refreshFamilyId,
                'scopes' => array_map(
                    static fn (ScopeEntityInterface $scope): string => $scope->getIdentifier(),
                    $accessTokenEntity->getScopes(),
                ),
                'nonce' => $this->context->authorizationNonce(),
                'authenticated_at' => $this->context->authenticatedAt(),
                'expires_at' => $accessTokenEntity->getExpiryDateTime(),
            ]));
        } catch (UniqueConstraintViolationException) {
            throw UniqueTokenIdentifierConstraintViolationException::create();
        }
    }

    public function revokeAccessToken(string $tokenId): void
    {
        AccessToken::query()
            ->where('jti_hash', hash('sha256', $tokenId))
            ->whereNull('revoked_at')
            ->update(['revoked_at' => Date::now()]);
    }

    public function isAccessTokenRevoked(string $tokenId): bool
    {
        $accessToken = AccessToken::query()
            ->where('jti_hash', hash('sha256', $tokenId))
            ->first();

        return $accessToken === null || ! $accessToken->isUsable();
    }

    private function findUserId(string $userIdentifier): int
    {
        $userId = DB::table('users')->where('uuid', $userIdentifier)->value('id');
        $validatedUserId = filter_var($userId, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);

        if ($validatedUserId === false) {
            throw new LogicException('The access token user does not exist.');
        }

        return $validatedUserId;
    }
}
