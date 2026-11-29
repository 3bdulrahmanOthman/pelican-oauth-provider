<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Support;

use Carbon\Carbon;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Events\Dispatcher as EventDispatcher;
use Illuminate\Support\DateFactory;
use Illuminate\Support\Facades\Facade;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use PanelAuth\OAuthProvider\Models\AccessToken;
use PanelAuth\OAuthProvider\Models\AuthorizationCode;
use PanelAuth\OAuthProvider\Models\OAuthClient;
use PanelAuth\OAuthProvider\Models\RefreshToken;
use PHPUnit\Framework\TestCase;

abstract class DatabaseTestCase extends TestCase
{
    protected const MIGRATIONS = [
        '001_create_oauth_provider_clients_table.php',
        '002_create_oauth_provider_authorization_codes_table.php',
        '003_create_oauth_provider_access_tokens_table.php',
        '004_create_oauth_provider_refresh_tokens_table.php',
        '005_create_oauth_provider_token_families_table.php',
    ];

    protected Capsule $capsule;

    protected function setUp(): void
    {
        parent::setUp();

        Carbon::setTestNow('2026-11-29 12:00:00');

        $this->capsule = new Capsule;
        $this->capsule->addConnection([
            'driver' => 'sqlite',
            'database' => ':memory:',
            'prefix' => '',
            'foreign_key_constraints' => true,
        ]);
        $this->capsule->setEventDispatcher(new EventDispatcher);
        $this->capsule->setAsGlobal();
        $this->capsule->bootEloquent();

        $container = $this->capsule->getContainer();
        $container->instance('db', $this->capsule->getDatabaseManager());
        $container->instance('db.schema', $this->capsule->getConnection()->getSchemaBuilder());
        $container->instance('date', new DateFactory);
        $container->instance('events', $this->capsule->getEventDispatcher());
        $container->instance('log', new class
        {
            public function error(string $message, array $context = []): void {}
        });
        Facade::setFacadeApplication($container);

        Schema::create('users', function (Blueprint $table): void {
            $table->increments('id');
            $table->string('uuid', 36)->unique();
        });

        $this->runMigrations();
    }

    protected function tearDown(): void
    {
        $this->capsule->getConnection()->disconnect();
        Model::clearBootedModels();
        Facade::clearResolvedInstances();
        Facade::setFacadeApplication(null);
        Carbon::setTestNow();

        parent::tearDown();
    }

    protected function runMigrations(): void
    {
        foreach (self::MIGRATIONS as $migration) {
            $path = dirname(__DIR__, 2).'/database/migrations/'.$migration;
            self::assertFileExists($path);

            $instance = require $path;
            $instance->up();
        }
    }

    protected function rollbackMigrations(): void
    {
        foreach (array_reverse(self::MIGRATIONS) as $migration) {
            $path = dirname(__DIR__, 2).'/database/migrations/'.$migration;
            self::assertFileExists($path);

            $instance = require $path;
            $instance->down();
        }
    }

    protected function insertUser(): int
    {
        return (int) Schema::getConnection()->table('users')->insertGetId([
            'uuid' => Str::uuid()->toString(),
        ]);
    }

    protected function insertClient(array $attributes = []): int
    {
        return (int) Schema::getConnection()->table('oauth_provider_clients')->insertGetId(array_merge([
            'client_id' => str_repeat('a', 43),
            'name' => 'Test client',
            'description' => null,
            'confidential' => true,
            'secret_hash' => str_repeat('b', 64),
            'redirect_uris' => '["https://client.example/callback"]',
            'scopes' => '["openid","profile"]',
            'revoked_at' => null,
        ], $attributes));
    }

    protected function clientAttributes(array $attributes = []): array
    {
        return array_merge([
            'client_id' => str_repeat('a', 43),
            'name' => 'Test client',
            'description' => null,
            'confidential' => true,
            'secret' => str_repeat('s', 43),
            'redirect_uris' => ['https://client.example/callback'],
            'scopes' => ['openid', 'profile'],
        ], $attributes);
    }

    protected function authorizationCodeAttributes(int $clientId, int $userId, array $attributes = []): array
    {
        return array_merge([
            'code' => 'raw-authorization-code',
            'client_id' => $clientId,
            'user_id' => $userId,
            'redirect_uri' => 'https://client.example/callback',
            'scopes' => ['openid'],
            'nonce' => null,
            'authenticated_at' => '2026-11-29 11:59:00',
            'expires_at' => '2026-11-29 12:01:00',
        ], $attributes);
    }

    protected function accessTokenAttributes(int $clientId, int $userId, array $attributes = []): array
    {
        return array_merge([
            'jti' => 'raw-access-token-jti',
            'client_id' => $clientId,
            'user_id' => $userId,
            'authorization_code_id' => null,
            'refresh_family_id' => '00000000-0000-4000-8000-000000000001',
            'scopes' => ['openid'],
            'nonce' => null,
            'authenticated_at' => '2026-11-29 11:59:00',
            'expires_at' => '2026-11-29 13:00:00',
        ], $attributes);
    }

    protected function refreshTokenAttributes(int $clientId, int $userId, array $attributes = []): array
    {
        return array_merge([
            'token' => 'raw-refresh-token',
            'client_id' => $clientId,
            'user_id' => $userId,
            'refresh_family_id' => '00000000-0000-4000-8000-000000000001',
            'scopes' => ['openid'],
            'expires_at' => '2026-12-29 12:00:00',
        ], $attributes);
    }

    protected function makeClient(array $attributes = []): OAuthClient
    {
        return OAuthClient::create($this->clientAttributes($attributes));
    }

    protected function makeAuthorizationCode(int $clientId, int $userId, array $attributes = []): AuthorizationCode
    {
        return AuthorizationCode::create($this->authorizationCodeAttributes($clientId, $userId, $attributes));
    }

    protected function makeAccessToken(int $clientId, int $userId, array $attributes = []): AccessToken
    {
        $attributes = $this->accessTokenAttributes($clientId, $userId, $attributes);
        $this->makeTokenFamily($clientId, $userId, [
            'refresh_family_id' => $attributes['refresh_family_id'],
            'authorization_code_id' => $attributes['authorization_code_id'],
        ]);

        return AccessToken::create($attributes);
    }

    protected function makeRefreshToken(int $clientId, int $userId, array $attributes = []): RefreshToken
    {
        $attributes = $this->refreshTokenAttributes($clientId, $userId, $attributes);
        $this->makeTokenFamily($clientId, $userId, [
            'refresh_family_id' => $attributes['refresh_family_id'],
        ]);

        return RefreshToken::create($attributes);
    }

    protected function makeTokenFamily(int $clientId, int $userId, array $attributes = []): int
    {
        $connection = Schema::getConnection();
        $familyId = $attributes['refresh_family_id'] ?? '00000000-0000-4000-8000-000000000001';
        $existingId = $connection->table('oauth_provider_token_families')->where('refresh_family_id', $familyId)->value('id');

        if ($existingId !== null) {
            return (int) $existingId;
        }

        return (int) $connection->table('oauth_provider_token_families')->insertGetId(array_merge([
            'refresh_family_id' => $familyId,
            'client_id' => $clientId,
            'user_id' => $userId,
            'authorization_code_id' => null,
        ], $attributes));
    }
}
