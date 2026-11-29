<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Repositories;

use PanelAuth\OAuthProvider\Entities\ClientEntity;
use PanelAuth\OAuthProvider\Repositories\ClientRepository;
use PanelAuth\OAuthProvider\Services\OAuthClientSecret;
use PanelAuth\OAuthProvider\Services\RedirectUriValidator;
use PanelAuth\OAuthProvider\Tests\Support\DatabaseTestCase;
use PHPUnit\Framework\Attributes\DataProvider;

final class ClientRepositoryTest extends DatabaseTestCase
{
    private ClientRepository $repository;

    protected function setUp(): void
    {
        parent::setUp();

        $this->repository = new ClientRepository(new OAuthClientSecret, new RedirectUriValidator);
    }

    public function test_it_maps_an_active_client_to_a_league_entity(): void
    {
        $client = $this->makeClient();

        $entity = $this->repository->getClientEntity($client->client_id);

        self::assertInstanceOf(ClientEntity::class, $entity);
        self::assertSame($client->client_id, $entity->getIdentifier());
        self::assertSame('Test client', $entity->getName());
        self::assertSame(['https://client.example/callback'], $entity->getRedirectUri());
        self::assertTrue($entity->isConfidential());
    }

    public function test_it_returns_null_for_unknown_and_revoked_clients(): void
    {
        $revoked = $this->makeClient();
        $revoked->revoke();

        self::assertNull($this->repository->getClientEntity(str_repeat('z', 43)));
        self::assertNull($this->repository->getClientEntity($revoked->client_id));
    }

    public function test_it_validates_confidential_client_secrets_in_constant_time_service(): void
    {
        $client = $this->makeClient();

        self::assertTrue($this->repository->validateClient($client->client_id, str_repeat('s', 43), 'authorization_code'));
        self::assertFalse($this->repository->validateClient($client->client_id, str_repeat('x', 43), 'authorization_code'));
        self::assertFalse($this->repository->validateClient($client->client_id, 'malformed', 'authorization_code'));
        self::assertFalse($this->repository->validateClient($client->client_id, null, 'authorization_code'));
    }

    public function test_it_rejects_revoked_clients_and_unsupported_grants(): void
    {
        $client = $this->makeClient();
        $revoked = $this->makeClient(['client_id' => str_repeat('r', 43)]);
        $revoked->revoke();

        self::assertFalse($this->repository->validateClient($revoked->client_id, str_repeat('s', 43), 'authorization_code'));
        self::assertFalse($this->repository->validateClient($client->client_id, str_repeat('s', 43), 'client_credentials'));
    }

    public function test_public_clients_do_not_accept_a_secret(): void
    {
        $client = $this->makeClient([
            'confidential' => false,
            'secret' => null,
        ]);

        self::assertTrue($this->repository->validateClient($client->client_id, null, 'authorization_code'));
        self::assertTrue($this->repository->validateClient($client->client_id, '', 'authorization_code'));
        self::assertFalse($this->repository->validateClient($client->client_id, str_repeat('s', 43), 'authorization_code'));
    }

    public function test_it_rejects_malformed_stored_redirect_metadata(): void
    {
        $empty = $this->makeClient([
            'client_id' => str_repeat('e', 43),
            'redirect_uris' => [],
        ]);
        $nonString = $this->makeClient([
            'client_id' => str_repeat('n', 43),
            'redirect_uris' => ['https://client.example/callback', 42],
        ]);
        $associative = $this->makeClient([
            'client_id' => str_repeat('a', 43),
            'redirect_uris' => ['callback' => 'https://client.example/callback'],
        ]);

        foreach ([$empty, $nonString, $associative] as $client) {
            self::assertNull($this->repository->getClientEntity($client->client_id));
            self::assertFalse($this->repository->validateClient($client->client_id, str_repeat('s', 43), 'authorization_code'));
        }
    }

    #[DataProvider('unsafeStoredRedirectUris')]
    public function test_it_rejects_stored_redirect_uris_that_violate_registration_policy(array $redirectUris): void
    {
        $client = $this->makeClient(['redirect_uris' => $redirectUris]);

        self::assertNull($this->repository->getClientEntity($client->client_id));
        self::assertFalse($this->repository->validateClient($client->client_id, str_repeat('s', 43), 'authorization_code'));
    }

    public static function unsafeStoredRedirectUris(): array
    {
        return [
            'non-loopback HTTP' => [['http://attacker.example/callback']],
            'loopback HTTP without explicit opt-in' => [['http://127.0.0.1:8000/callback']],
            'custom scheme' => [['myapp://callback']],
            'embedded credentials' => [['https://user:password@client.example/callback']],
            'fragment' => [['https://client.example/callback#fragment']],
            'malformed percent encoding' => [['https://client.example/%zz']],
            'one unsafe URI invalidates the list' => [[
                'https://client.example/callback',
                'http://attacker.example/callback',
            ]],
        ];
    }

    public function test_it_allows_loopback_http_only_with_explicit_registration_opt_in(): void
    {
        $repository = new ClientRepository(new OAuthClientSecret, new RedirectUriValidator, true);
        $client = $this->makeClient([
            'redirect_uris' => ['http://127.0.0.1:8000/callback'],
        ]);

        $entity = $repository->getClientEntity($client->client_id);

        self::assertInstanceOf(ClientEntity::class, $entity);
        self::assertSame(['http://127.0.0.1:8000/callback'], $entity->getRedirectUri());
        self::assertTrue($repository->validateClient($client->client_id, str_repeat('s', 43), 'authorization_code'));
    }
}
