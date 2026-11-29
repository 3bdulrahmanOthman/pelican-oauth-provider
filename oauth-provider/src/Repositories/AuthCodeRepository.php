<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Repositories;

use DateTimeImmutable;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\DB;
use League\OAuth2\Server\Entities\AuthCodeEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Exception\UniqueTokenIdentifierConstraintViolationException;
use League\OAuth2\Server\Repositories\AuthCodeRepositoryInterface;
use LogicException;
use PanelAuth\OAuthProvider\Entities\AuthCodeEntity;
use PanelAuth\OAuthProvider\Models\AuthorizationCode;
use PanelAuth\OAuthProvider\Models\OAuthClient;
use PanelAuth\OAuthProvider\Services\OAuthContext;

final class AuthCodeRepository implements AuthCodeRepositoryInterface
{
    public function __construct(private readonly OAuthContext $context) {}

    public function getNewAuthCode(): AuthCodeEntityInterface
    {
        return new AuthCodeEntity;
    }

    public function persistNewAuthCode(AuthCodeEntityInterface $authCodeEntity): void
    {
        $client = OAuthClient::usable()
            ->where('client_id', $authCodeEntity->getClient()->getIdentifier())
            ->first();

        if ($client === null) {
            throw new LogicException('The authorization code client is not available.');
        }

        $userIdentifier = $authCodeEntity->getUserIdentifier()
            ?? throw new LogicException('Authorization codes require a Pelican user.');
        $userId = $this->findUserId($userIdentifier);

        $authenticatedAt = $this->context->authenticatedAt()
            ?? throw new LogicException('Authorization request metadata has not been set.');

        $redirectUri = $authCodeEntity->getRedirectUri();

        if ($redirectUri === null) {
            $registeredRedirectUris = $authCodeEntity->getClient()->getRedirectUri();
            $redirectUri = is_array($registeredRedirectUris)
                ? ($registeredRedirectUris[0] ?? null)
                : $registeredRedirectUris;
        }

        if ($redirectUri === null || $redirectUri === '') {
            throw new LogicException('The authorization code redirect URI is not available.');
        }

        try {
            DB::transaction(fn (): AuthorizationCode => AuthorizationCode::query()->create([
                'code' => $authCodeEntity->getIdentifier(),
                'client_id' => $client->id,
                'user_id' => $userId,
                'redirect_uri' => $redirectUri,
                'scopes' => array_map(
                    static fn (ScopeEntityInterface $scope): string => $scope->getIdentifier(),
                    $authCodeEntity->getScopes(),
                ),
                'nonce' => $this->context->authorizationNonce(),
                'authenticated_at' => $authenticatedAt,
                'expires_at' => $authCodeEntity->getExpiryDateTime(),
            ]));
        } catch (UniqueConstraintViolationException) {
            throw UniqueTokenIdentifierConstraintViolationException::create();
        }
    }

    public function revokeAuthCode(string $codeId): void
    {
        $authorizationCode = $this->findByCodeId($codeId);

        if ($authorizationCode === null) {
            $this->queueKnownAuthorizationCodeRevocation();

            throw OAuthServerException::invalidGrant('Authorization code is no longer available.');
        }

        $consumed = $authorizationCode->newQuery()
            ->whereKey($authorizationCode->getKey())
            ->whereNull('consumed_at')
            ->whereNull('revoked_at')
            ->where('expires_at', '>', Date::now())
            ->update(['consumed_at' => Date::now()]);

        if ($consumed !== 1) {
            $this->context->queueAuthorizationCodeRevocation($authorizationCode->id);
            $authorizationCode->refresh();

            throw OAuthServerException::invalidGrant('Authorization code has already been used.');
        }

        $authorizationCode->setAttribute('consumed_at', Date::now());
        $authorizationCode->syncOriginalAttribute('consumed_at');
    }

    public function isAuthCodeRevoked(string $codeId): bool
    {
        $authorizationCode = $this->findByCodeId($codeId);

        if ($authorizationCode === null) {
            return true;
        }

        if ($authorizationCode->isConsumed() || $authorizationCode->isRevoked()) {
            $this->context->queueAuthorizationCodeRevocation($authorizationCode->id);

            return true;
        }

        if (! $authorizationCode->isUsable() || $authorizationCode->authenticated_at === null) {
            return true;
        }

        $this->context->setValidatedAuthorizationCode(
            $authorizationCode->id,
            $authorizationCode->nonce,
            DateTimeImmutable::createFromInterface($authorizationCode->authenticated_at),
        );

        return false;
    }

    private function findByCodeId(string $codeId): ?AuthorizationCode
    {
        $query = AuthorizationCode::query()->where('code_hash', hash('sha256', $codeId));
        $query->getQuery()->lockForUpdate();

        return $query->first();
    }

    private function queueKnownAuthorizationCodeRevocation(): void
    {
        $authorizationCodeId = $this->context->authorizationCodeId();

        if ($authorizationCodeId !== null) {
            $this->context->queueAuthorizationCodeRevocation($authorizationCodeId);
        }
    }

    private function findUserId(string $userIdentifier): int
    {
        $userId = DB::table('users')->where('uuid', $userIdentifier)->value('id');
        $validatedUserId = filter_var($userId, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);

        if ($validatedUserId === false) {
            throw new LogicException('The authorization code user does not exist.');
        }

        return $validatedUserId;
    }
}
