<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Repositories;

use League\OAuth2\Server\Exception\OAuthServerException;
use PanelAuth\OAuthProvider\Entities\ClientEntity;
use PanelAuth\OAuthProvider\Entities\ScopeEntity;
use PanelAuth\OAuthProvider\Repositories\ScopeRepository;
use PanelAuth\OAuthProvider\Services\ScopeRegistry;
use PanelAuth\OAuthProvider\Tests\Support\DatabaseTestCase;

final class ScopeRepositoryTest extends DatabaseTestCase
{
    private ScopeRepository $repository;

    protected function setUp(): void
    {
        parent::setUp();

        $this->repository = new ScopeRepository(new ScopeRegistry);
    }

    public function test_it_resolves_only_registered_scopes(): void
    {
        $scope = $this->repository->getScopeEntityByIdentifier('openid');

        self::assertInstanceOf(ScopeEntity::class, $scope);
        self::assertSame('openid', $scope->getIdentifier());
        self::assertNull($this->repository->getScopeEntityByIdentifier('admin'));
    }

    public function test_it_finalizes_scopes_allowed_for_the_client(): void
    {
        $client = $this->makeClient();
        $entity = new ClientEntity($client->client_id, $client->name, $client->redirect_uris, true);
        $scopes = [
            new ScopeEntity('openid'),
            new ScopeEntity('profile'),
        ];

        $finalized = $this->repository->finalizeScopes($scopes, 'authorization_code', $entity);

        self::assertSame($scopes, $finalized);
    }

    public function test_it_rejects_scope_escalation(): void
    {
        $client = $this->makeClient();
        $entity = new ClientEntity($client->client_id, $client->name, $client->redirect_uris, true);

        $this->expectException(OAuthServerException::class);

        $this->repository->finalizeScopes([new ScopeEntity('email')], 'authorization_code', $entity);
    }

    public function test_it_rejects_unsupported_grants(): void
    {
        $client = $this->makeClient();
        $entity = new ClientEntity($client->client_id, $client->name, $client->redirect_uris, true);

        $this->expectException(OAuthServerException::class);

        $this->repository->finalizeScopes([new ScopeEntity('openid')], 'client_credentials', $entity);
    }

    public function test_it_rejects_a_revoked_client(): void
    {
        $client = $this->makeClient();
        $client->revoke();
        $entity = new ClientEntity($client->client_id, $client->name, $client->redirect_uris, true);

        $this->expectException(OAuthServerException::class);

        $this->repository->finalizeScopes([new ScopeEntity('openid')], 'authorization_code', $entity);
    }

    public function test_it_rejects_an_unknown_user_for_user_bound_grants(): void
    {
        $client = $this->makeClient();
        $entity = new ClientEntity($client->client_id, $client->name, $client->redirect_uris, true);

        $this->expectException(OAuthServerException::class);

        $this->repository->finalizeScopes([new ScopeEntity('openid')], 'refresh_token', $entity, 'missing-user');
    }
}
