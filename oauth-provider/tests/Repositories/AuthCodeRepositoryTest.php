<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Repositories;

use App\Models\User;
use DateTimeImmutable;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Schema;
use League\OAuth2\Server\Entities\AuthCodeEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Exception\UniqueTokenIdentifierConstraintViolationException;
use PanelAuth\OAuthProvider\Entities\AuthCodeEntity;
use PanelAuth\OAuthProvider\Entities\ClientEntity;
use PanelAuth\OAuthProvider\Entities\ScopeEntity;
use PanelAuth\OAuthProvider\Models\AuthorizationCode;
use PanelAuth\OAuthProvider\Repositories\AuthCodeRepository;
use PanelAuth\OAuthProvider\Services\OAuthContext;
use PanelAuth\OAuthProvider\Tests\Support\DatabaseTestCase;

final class AuthCodeRepositoryTest extends DatabaseTestCase
{
    private OAuthContext $context;

    private AuthCodeRepository $repository;

    protected function setUp(): void
    {
        parent::setUp();

        $this->context = new OAuthContext;
        $this->repository = new AuthCodeRepository($this->context);
    }

    public function test_it_creates_league_authorization_code_entities(): void
    {
        self::assertInstanceOf(AuthCodeEntityInterface::class, $this->repository->getNewAuthCode());
    }

    public function test_it_persists_only_the_code_hash_and_protocol_metadata(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $userUuid = User::query()->findOrFail($userId)->uuid;
        $authenticatedAt = new DateTimeImmutable('2026-11-29 11:59:00');
        $this->context->setAuthorizationRequestMetadata('nonce-value', $authenticatedAt);

        $entity = $this->authorizationCodeEntity($client, $userUuid);

        $this->repository->persistNewAuthCode($entity);

        $code = AuthorizationCode::query()->sole();
        self::assertSame(hash('sha256', 'raw-authorization-code'), $code->code_hash);
        self::assertNotSame('raw-authorization-code', $code->code_hash);
        self::assertSame($client->id, $code->client_id);
        self::assertSame($userId, $code->user_id);
        self::assertSame('https://client.example/callback', $code->redirect_uri);
        self::assertSame(['openid', 'profile'], $code->scopes);
        self::assertSame('nonce-value', $code->nonce);
        self::assertSame($authenticatedAt->getTimestamp(), $code->authenticated_at->getTimestamp());
        self::assertSame($entity->getExpiryDateTime()->getTimestamp(), $code->expires_at->getTimestamp());
        self::assertNull($code->consumed_at);
        self::assertNull($code->revoked_at);
    }

    public function test_it_translates_unique_identifier_collisions_for_league_retries(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $userUuid = User::query()->findOrFail($userId)->uuid;
        $this->context->setAuthorizationRequestMetadata(null, new DateTimeImmutable);
        $this->makeAuthorizationCode($client->id, $userId);

        $this->expectException(UniqueTokenIdentifierConstraintViolationException::class);

        $this->repository->persistNewAuthCode($this->authorizationCodeEntity($client, $userUuid));
    }

    public function test_unknown_codes_fail_closed(): void
    {
        self::assertTrue($this->repository->isAuthCodeRevoked('missing-code'));
    }

    public function test_it_loads_metadata_for_a_usable_code(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $code = $this->makeAuthorizationCode($client->id, $userId, ['nonce' => 'nonce-value']);

        self::assertFalse($this->repository->isAuthCodeRevoked('raw-authorization-code'));
        self::assertSame($code->id, $this->context->authorizationCodeId());
        self::assertSame('nonce-value', $this->context->authorizationNonce());
        self::assertSame(
            $code->authenticated_at->getTimestamp(),
            $this->context->authenticatedAt()?->getTimestamp(),
        );
    }

    public function test_consumed_revoked_and_expired_codes_are_rejected(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $consumed = $this->makeAuthorizationCode($client->id, $userId, ['code' => 'consumed-code']);
        $consumed->forceFill(['consumed_at' => Date::now()])->save();
        $revoked = $this->makeAuthorizationCode($client->id, $userId, ['code' => 'revoked-code']);
        $revoked->revoke();
        $this->makeAuthorizationCode($client->id, $userId, [
            'code' => 'expired-code',
            'expires_at' => '2026-11-29 11:59:59',
        ]);

        self::assertTrue($this->repository->isAuthCodeRevoked('consumed-code'));
        self::assertTrue($this->repository->isAuthCodeRevoked('revoked-code'));
        self::assertTrue($this->repository->isAuthCodeRevoked('expired-code'));
        self::assertSame([$consumed->id, $revoked->id], $this->context->pendingAuthorizationCodes());
    }

    public function test_it_atomically_marks_a_code_consumed(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $code = $this->makeAuthorizationCode($client->id, $userId);
        $this->repository->isAuthCodeRevoked('raw-authorization-code');

        $this->repository->revokeAuthCode('raw-authorization-code');

        $code->refresh();
        self::assertNotNull($code->consumed_at);
        self::assertNull($code->revoked_at);
        self::assertSame([], $this->context->pendingAuthorizationCodes());
    }

    public function test_a_losing_consumption_attempt_queues_the_code_for_family_revocation(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $code = $this->makeAuthorizationCode($client->id, $userId);
        $this->repository->isAuthCodeRevoked('raw-authorization-code');
        Schema::getConnection()->table('oauth_provider_authorization_codes')
            ->where('id', $code->id)
            ->update(['consumed_at' => Date::now()]);

        try {
            $this->repository->revokeAuthCode('raw-authorization-code');
            self::fail('A consumed authorization code must not be reused.');
        } catch (OAuthServerException $exception) {
            self::assertSame('invalid_grant', $exception->getPayload()['error']);
        }

        self::assertSame([$code->id], $this->context->pendingAuthorizationCodes());
    }

    private function authorizationCodeEntity(object $client, string $userUuid): AuthCodeEntity
    {
        $entity = new AuthCodeEntity;
        $entity->setIdentifier('raw-authorization-code');
        $entity->setClient(new ClientEntity(
            $client->client_id,
            $client->name,
            $client->redirect_uris,
            $client->isConfidential(),
        ));
        $entity->setUserIdentifier($userUuid);
        $entity->setRedirectUri('https://client.example/callback');
        $entity->setExpiryDateTime(new DateTimeImmutable('2026-11-29 12:01:00'));
        $entity->addScope(new ScopeEntity('openid'));
        $entity->addScope(new ScopeEntity('profile'));

        return $entity;
    }
}
