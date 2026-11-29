<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Repositories;

use App\Models\User;
use DateTimeImmutable;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Schema;
use League\OAuth2\Server\Entities\RefreshTokenEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Exception\UniqueTokenIdentifierConstraintViolationException;
use LogicException;
use PanelAuth\OAuthProvider\Entities\AccessTokenEntity;
use PanelAuth\OAuthProvider\Entities\ClientEntity;
use PanelAuth\OAuthProvider\Entities\RefreshTokenEntity;
use PanelAuth\OAuthProvider\Entities\ScopeEntity;
use PanelAuth\OAuthProvider\Models\OAuthClient;
use PanelAuth\OAuthProvider\Models\RefreshToken;
use PanelAuth\OAuthProvider\Repositories\RefreshTokenRepository;
use PanelAuth\OAuthProvider\Services\OAuthContext;
use PanelAuth\OAuthProvider\Services\TokenFamilyService;
use PanelAuth\OAuthProvider\Tests\Support\DatabaseTestCase;

final class RefreshTokenRepositoryTest extends DatabaseTestCase
{
    private OAuthContext $context;

    private RefreshTokenRepository $repository;

    protected function setUp(): void
    {
        parent::setUp();

        $this->context = new OAuthContext;
        $this->repository = new RefreshTokenRepository($this->context, new TokenFamilyService);
    }

    public function test_it_creates_league_refresh_token_entities(): void
    {
        self::assertInstanceOf(RefreshTokenEntityInterface::class, $this->repository->getNewRefreshToken());
    }

    public function test_it_persists_only_the_token_hash_and_the_validated_family(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $userUuid = User::query()->findOrFail($userId)->uuid;
        $code = $this->makeAuthorizationCode($client->id, $userId);
        $familyId = $this->context->setValidatedAuthorizationCode($code->id, null, new DateTimeImmutable);
        $entity = $this->refreshTokenEntity($client, $userUuid);

        $this->repository->persistNewRefreshToken($entity);

        $token = RefreshToken::query()->sole();
        self::assertSame(hash('sha256', 'raw-refresh-token'), $token->token_hash);
        self::assertNotSame('raw-refresh-token', $token->token_hash);
        self::assertSame($client->id, $token->client_id);
        self::assertSame($userId, $token->user_id);
        self::assertSame($familyId, $token->refresh_family_id);
        self::assertSame(['openid', 'profile'], $token->scopes);
        self::assertSame($entity->getExpiryDateTime()->getTimestamp(), $token->expires_at->getTimestamp());
        self::assertNull($token->rotated_at);
        self::assertNull($token->revoked_at);

        $family = Schema::getConnection()->table('oauth_provider_token_families')
            ->where('refresh_family_id', $familyId)
            ->first();
        self::assertNotNull($family);
        self::assertSame($client->id, $family->client_id);
        self::assertSame($userId, $family->user_id);
        self::assertSame($code->id, $family->authorization_code_id);
        self::assertNull($family->revoked_at);
    }

    public function test_it_translates_unique_identifier_collisions_for_league_retries(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $userUuid = User::query()->findOrFail($userId)->uuid;
        $code = $this->makeAuthorizationCode($client->id, $userId);
        $this->context->setValidatedAuthorizationCode($code->id, null, new DateTimeImmutable);
        $this->makeRefreshToken($client->id, $userId);

        $this->expectException(UniqueTokenIdentifierConstraintViolationException::class);

        $this->repository->persistNewRefreshToken($this->refreshTokenEntity($client, $userUuid));
    }

    public function test_it_requires_a_validated_family_before_persistence(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $userUuid = User::query()->findOrFail($userId)->uuid;

        $this->expectException(LogicException::class);

        $this->repository->persistNewRefreshToken($this->refreshTokenEntity($client, $userUuid));
    }

    public function test_it_loads_the_family_for_a_usable_refresh_token(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $token = $this->makeRefreshToken($client->id, $userId);

        self::assertFalse($this->repository->isRefreshTokenRevoked('raw-refresh-token'));
        self::assertSame($token->id, $this->context->refreshTokenId());
        self::assertSame($token->refresh_family_id, $this->context->requireRefreshFamilyId());
    }

    public function test_a_revoked_family_fails_closed_even_when_the_token_row_is_active(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $token = $this->makeRefreshToken($client->id, $userId);
        Schema::getConnection()->table('oauth_provider_token_families')
            ->where('refresh_family_id', $token->refresh_family_id)
            ->update(['revoked_at' => Date::now()]);

        self::assertTrue($this->repository->isRefreshTokenRevoked('raw-refresh-token'));
        self::assertSame([$token->refresh_family_id], $this->context->pendingRefreshFamilies());
    }

    public function test_a_missing_family_anchor_fails_closed(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $token = $this->makeRefreshToken($client->id, $userId);
        Schema::getConnection()->table('oauth_provider_token_families')
            ->where('refresh_family_id', $token->refresh_family_id)
            ->delete();

        self::assertTrue($this->repository->isRefreshTokenRevoked('raw-refresh-token'));
        self::assertSame([$token->refresh_family_id], $this->context->pendingRefreshFamilies());
    }

    public function test_a_family_owned_by_another_user_fails_closed(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $otherUserId = $this->insertUser();
        $token = $this->makeRefreshToken($client->id, $userId);
        Schema::getConnection()->table('oauth_provider_token_families')
            ->where('refresh_family_id', $token->refresh_family_id)
            ->update(['user_id' => $otherUserId]);

        self::assertTrue($this->repository->isRefreshTokenRevoked('raw-refresh-token'));
        self::assertSame([$token->refresh_family_id], $this->context->pendingRefreshFamilies());
    }

    public function test_unknown_tokens_fail_closed(): void
    {
        self::assertTrue($this->repository->isRefreshTokenRevoked('missing-token'));
    }

    public function test_rotated_tokens_are_replay_and_queue_the_entire_family(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $token = $this->makeRefreshToken($client->id, $userId);
        Schema::getConnection()->table('oauth_provider_refresh_tokens')
            ->where('id', $token->id)
            ->update(['rotated_at' => Date::now()]);

        self::assertTrue($this->repository->isRefreshTokenRevoked('raw-refresh-token'));
        self::assertSame([$token->refresh_family_id], $this->context->pendingRefreshFamilies());
    }

    public function test_revoked_and_expired_tokens_fail_closed(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $revoked = $this->makeRefreshToken($client->id, $userId, ['token' => 'revoked-token']);
        $revoked->revoke();
        $this->makeRefreshToken($client->id, $userId, [
            'token' => 'expired-token',
            'expires_at' => '2026-11-29 11:59:59',
        ]);

        self::assertTrue($this->repository->isRefreshTokenRevoked('revoked-token'));
        self::assertTrue($this->repository->isRefreshTokenRevoked('expired-token'));
    }

    public function test_it_atomically_marks_a_refresh_token_rotated(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $token = $this->makeRefreshToken($client->id, $userId);
        $this->repository->isRefreshTokenRevoked('raw-refresh-token');

        $this->repository->revokeRefreshToken('raw-refresh-token');

        $token->refresh();
        self::assertNotNull($token->rotated_at);
        self::assertNull($token->revoked_at);
        self::assertSame([], $this->context->pendingRefreshFamilies());
    }

    public function test_a_losing_rotation_attempt_queues_the_family_for_post_rollback_revocation(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $token = $this->makeRefreshToken($client->id, $userId);
        $this->repository->isRefreshTokenRevoked('raw-refresh-token');
        Schema::getConnection()->table('oauth_provider_refresh_tokens')
            ->where('id', $token->id)
            ->update(['rotated_at' => Date::now()]);

        try {
            $this->repository->revokeRefreshToken('raw-refresh-token');
            self::fail('A rotated refresh token must not be reused.');
        } catch (OAuthServerException $exception) {
            self::assertSame('invalid_grant', $exception->getPayload()['error']);
        }

        self::assertSame([$token->refresh_family_id], $this->context->pendingRefreshFamilies());
    }

    private function refreshTokenEntity(OAuthClient $client, string $userUuid): RefreshTokenEntity
    {
        $accessToken = new AccessTokenEntity('https://panel.example');
        $accessToken->setIdentifier('raw-access-token-jti');
        $accessToken->setClient(new ClientEntity(
            $client->client_id,
            $client->name,
            $client->redirect_uris,
            $client->isConfidential(),
        ));
        $accessToken->setUserIdentifier($userUuid);
        $accessToken->setExpiryDateTime(new DateTimeImmutable('2026-11-29 13:00:00'));
        $accessToken->addScope(new ScopeEntity('openid'));
        $accessToken->addScope(new ScopeEntity('profile'));

        $refreshToken = new RefreshTokenEntity;
        $refreshToken->setIdentifier('raw-refresh-token');
        $refreshToken->setExpiryDateTime(new DateTimeImmutable('2026-12-29 12:00:00'));
        $refreshToken->setAccessToken($accessToken);

        return $refreshToken;
    }
}
