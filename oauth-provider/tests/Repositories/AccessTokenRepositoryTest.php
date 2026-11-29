<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Repositories;

use App\Models\User;
use DateTimeImmutable;
use FilesystemIterator;
use Illuminate\Support\Facades\Schema;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Exception\UniqueTokenIdentifierConstraintViolationException;
use LogicException;
use PanelAuth\OAuthProvider\Entities\ClientEntity;
use PanelAuth\OAuthProvider\Entities\ScopeEntity;
use PanelAuth\OAuthProvider\Models\AccessToken;
use PanelAuth\OAuthProvider\Repositories\AccessTokenRepository;
use PanelAuth\OAuthProvider\Services\EncryptedKeyStore;
use PanelAuth\OAuthProvider\Services\JwtKeyService;
use PanelAuth\OAuthProvider\Services\OAuthContext;
use PanelAuth\OAuthProvider\Services\TokenFamilyService;
use PanelAuth\OAuthProvider\Tests\Support\AuthenticatedTestKeyEncryptor;
use PanelAuth\OAuthProvider\Tests\Support\DatabaseTestCase;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use SplFileInfo;

final class AccessTokenRepositoryTest extends DatabaseTestCase
{
    private OAuthContext $context;

    private AccessTokenRepository $repository;

    private string $keyDirectory;

    protected function setUp(): void
    {
        parent::setUp();

        $this->context = new OAuthContext;
        $this->keyDirectory = sys_get_temp_dir().'/pelican-oauth-provider-repository-'.bin2hex(random_bytes(8));
        $keyService = new JwtKeyService(
            new EncryptedKeyStore($this->keyDirectory, new AuthenticatedTestKeyEncryptor, 2048),
        );
        $this->repository = new AccessTokenRepository(
            $this->context,
            'https://panel.example',
            new TokenFamilyService,
            $keyService,
        );
    }

    protected function tearDown(): void
    {
        if (is_dir($this->keyDirectory)) {
            $iterator = new RecursiveIteratorIterator(
                new RecursiveDirectoryIterator($this->keyDirectory, FilesystemIterator::SKIP_DOTS),
                RecursiveIteratorIterator::CHILD_FIRST,
            );

            /** @var SplFileInfo $file */
            foreach ($iterator as $file) {
                if ($file->isDir()) {
                    rmdir($file->getPathname());
                } else {
                    unlink($file->getPathname());
                }
            }

            rmdir($this->keyDirectory);
        }

        parent::tearDown();
    }

    public function test_it_creates_access_tokens_with_the_requested_protocol_metadata(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $userUuid = User::query()->findOrFail($userId)->uuid;
        $clientEntity = new ClientEntity($client->client_id, $client->name, $client->redirect_uris, true);
        $scopes = [new ScopeEntity('openid'), new ScopeEntity('profile')];

        $entity = $this->repository->getNewToken($clientEntity, $scopes, $userUuid);

        self::assertInstanceOf(AccessTokenEntityInterface::class, $entity);
        self::assertSame($clientEntity, $entity->getClient());
        self::assertSame($userUuid, $entity->getUserIdentifier());
        self::assertSame($scopes, $entity->getScopes());
    }

    public function test_it_persists_only_the_jti_hash_and_authorization_metadata(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $userUuid = User::query()->findOrFail($userId)->uuid;
        $code = $this->makeAuthorizationCode($client->id, $userId);
        $authenticatedAt = new DateTimeImmutable('2026-11-29 11:59:00');
        $familyId = $this->context->setValidatedAuthorizationCode($code->id, 'nonce-value', $authenticatedAt);
        $entity = $this->repository->getNewToken(
            new ClientEntity($client->client_id, $client->name, $client->redirect_uris, true),
            [new ScopeEntity('openid')],
            $userUuid,
        );
        $entity->setIdentifier('raw-access-token-jti');
        $entity->setExpiryDateTime(new DateTimeImmutable('2026-11-29 13:00:00'));

        $this->repository->persistNewAccessToken($entity);

        $token = AccessToken::query()->sole();
        self::assertSame(hash('sha256', 'raw-access-token-jti'), $token->jti_hash);
        self::assertNotSame('raw-access-token-jti', $token->jti_hash);
        self::assertSame($client->id, $token->client_id);
        self::assertSame($userId, $token->user_id);
        self::assertSame($code->id, $token->authorization_code_id);
        self::assertSame($familyId, $token->refresh_family_id);
        self::assertSame(['openid'], $token->scopes);
        self::assertSame('nonce-value', $token->nonce);
        self::assertSame($authenticatedAt->getTimestamp(), $token->authenticated_at->getTimestamp());
        self::assertSame($entity->getExpiryDateTime()->getTimestamp(), $token->expires_at->getTimestamp());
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

    public function test_it_rejects_a_family_owned_by_another_user(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $otherUserId = $this->insertUser();
        $userUuid = User::query()->findOrFail($userId)->uuid;
        $code = $this->makeAuthorizationCode($client->id, $userId);
        $familyId = $this->context->setValidatedAuthorizationCode($code->id, null, new DateTimeImmutable);
        $this->makeTokenFamily($client->id, $otherUserId, ['refresh_family_id' => $familyId]);
        $entity = $this->repository->getNewToken(
            new ClientEntity($client->client_id, $client->name, $client->redirect_uris, true),
            [new ScopeEntity('openid')],
            $userUuid,
        );
        $entity->setIdentifier('raw-access-token-jti');
        $entity->setExpiryDateTime(new DateTimeImmutable('2026-11-29 13:00:00'));

        $this->expectException(LogicException::class);

        $this->repository->persistNewAccessToken($entity);
    }

    public function test_it_does_not_issue_tokens_into_a_revoked_family(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $userUuid = User::query()->findOrFail($userId)->uuid;
        $code = $this->makeAuthorizationCode($client->id, $userId);
        $familyId = $this->context->setValidatedAuthorizationCode($code->id, null, new DateTimeImmutable);
        $this->makeTokenFamily($client->id, $userId, [
            'refresh_family_id' => $familyId,
            'authorization_code_id' => $code->id,
        ]);
        Schema::getConnection()->table('oauth_provider_token_families')
            ->where('refresh_family_id', $familyId)
            ->update(['revoked_at' => '2026-11-29 12:00:00']);
        $entity = $this->repository->getNewToken(
            new ClientEntity($client->client_id, $client->name, $client->redirect_uris, true),
            [new ScopeEntity('openid')],
            $userUuid,
        );
        $entity->setIdentifier('raw-access-token-jti');
        $entity->setExpiryDateTime(new DateTimeImmutable('2026-11-29 13:00:00'));

        $this->expectException(LogicException::class);

        $this->repository->persistNewAccessToken($entity);
    }

    public function test_it_translates_unique_identifier_collisions_for_league_retries(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $userUuid = User::query()->findOrFail($userId)->uuid;
        $code = $this->makeAuthorizationCode($client->id, $userId);
        $this->context->setValidatedAuthorizationCode($code->id, null, new DateTimeImmutable);
        $this->makeAccessToken($client->id, $userId);
        $entity = $this->repository->getNewToken(
            new ClientEntity($client->client_id, $client->name, $client->redirect_uris, true),
            [new ScopeEntity('openid')],
            $userUuid,
        );
        $entity->setIdentifier('raw-access-token-jti');
        $entity->setExpiryDateTime(new DateTimeImmutable('2026-11-29 13:00:00'));

        $this->expectException(UniqueTokenIdentifierConstraintViolationException::class);

        $this->repository->persistNewAccessToken($entity);
    }

    public function test_it_requires_validated_exchange_metadata_before_persistence(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $userUuid = User::query()->findOrFail($userId)->uuid;
        $entity = $this->repository->getNewToken(
            new ClientEntity($client->client_id, $client->name, $client->redirect_uris, true),
            [new ScopeEntity('openid')],
            $userUuid,
        );
        $entity->setIdentifier('raw-access-token-jti');
        $entity->setExpiryDateTime(new DateTimeImmutable('2026-11-29 13:00:00'));

        $this->expectException(LogicException::class);

        $this->repository->persistNewAccessToken($entity);
    }

    public function test_unknown_revoked_and_expired_tokens_fail_closed(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $revoked = $this->makeAccessToken($client->id, $userId, ['jti' => 'revoked-token']);
        $revoked->revoke();
        $this->makeAccessToken($client->id, $userId, [
            'jti' => 'expired-token',
            'expires_at' => '2026-11-29 11:59:59',
        ]);

        self::assertTrue($this->repository->isAccessTokenRevoked('missing-token'));
        self::assertTrue($this->repository->isAccessTokenRevoked('revoked-token'));
        self::assertTrue($this->repository->isAccessTokenRevoked('expired-token'));
    }

    public function test_it_reports_an_active_token_as_not_revoked(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $this->makeAccessToken($client->id, $userId);

        self::assertFalse($this->repository->isAccessTokenRevoked('raw-access-token-jti'));
    }

    public function test_it_revokes_tokens_idempotently_without_storing_the_jti(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $token = $this->makeAccessToken($client->id, $userId);

        $this->repository->revokeAccessToken('raw-access-token-jti');
        $this->repository->revokeAccessToken('raw-access-token-jti');

        $token->refresh();
        self::assertNotNull($token->revoked_at);
        self::assertSame(hash('sha256', 'raw-access-token-jti'), $token->jti_hash);
        self::assertTrue($this->repository->isAccessTokenRevoked('raw-access-token-jti'));
    }
}
