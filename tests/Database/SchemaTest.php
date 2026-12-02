<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Database;

use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
use PanelAuth\OAuthProvider\Tests\Support\DatabaseTestCase;

final class SchemaTest extends DatabaseTestCase
{
    private const EXPECTED_COLUMNS = [
        'oauth_provider_clients' => [
            'id', 'client_id', 'name', 'description', 'confidential', 'secret_hash',
            'redirect_uris', 'scopes', 'revoked_at', 'created_at', 'updated_at',
        ],
        'oauth_provider_authorization_codes' => [
            'id', 'code_hash', 'client_id', 'user_id', 'redirect_uri', 'scopes', 'nonce',
            'authenticated_at', 'expires_at', 'revoked_at', 'consumed_at', 'created_at', 'updated_at',
        ],
        'oauth_provider_access_tokens' => [
            'id', 'jti_hash', 'client_id', 'user_id', 'authorization_code_id', 'refresh_family_id',
            'scopes', 'nonce', 'authenticated_at', 'expires_at', 'revoked_at', 'created_at', 'updated_at',
        ],
        'oauth_provider_refresh_tokens' => [
            'id', 'token_hash', 'client_id', 'user_id', 'refresh_family_id', 'scopes',
            'expires_at', 'revoked_at', 'rotated_at', 'created_at', 'updated_at',
        ],
        'oauth_provider_token_families' => [
            'id', 'refresh_family_id', 'client_id', 'user_id', 'authorization_code_id',
            'revoked_at', 'created_at', 'updated_at',
        ],
    ];

    public function test_it_creates_all_tables_with_only_hashed_credential_columns(): void
    {
        foreach (self::EXPECTED_COLUMNS as $table => $columns) {
            self::assertTrue(Schema::hasTable($table));
            self::assertSame($columns, Schema::getColumnListing($table));
        }

        foreach (self::EXPECTED_COLUMNS as $table => $columns) {
            foreach (['secret', 'code', 'access_token', 'refresh_token', 'token'] as $rawColumn) {
                self::assertNotContains($rawColumn, $columns, $table.' must not store raw credentials.');
            }
        }
    }

    public function test_it_adds_unique_and_query_indexes(): void
    {
        self::assertTrue($this->hasUniqueIndex('oauth_provider_clients', ['client_id']));
        self::assertTrue($this->hasIndex('oauth_provider_clients', ['revoked_at']));
        self::assertTrue($this->hasUniqueIndex('oauth_provider_authorization_codes', ['code_hash']));
        self::assertTrue($this->hasIndex('oauth_provider_authorization_codes', ['client_id', 'user_id']));
        self::assertTrue($this->hasIndex('oauth_provider_authorization_codes', ['user_id']));
        self::assertTrue($this->hasIndex('oauth_provider_authorization_codes', ['expires_at', 'revoked_at', 'consumed_at']));
        self::assertTrue($this->hasIndex('oauth_provider_authorization_codes', ['revoked_at']));
        self::assertTrue($this->hasIndex('oauth_provider_authorization_codes', ['consumed_at']));
        self::assertTrue($this->hasUniqueIndex('oauth_provider_access_tokens', ['jti_hash']));
        self::assertTrue($this->hasIndex('oauth_provider_access_tokens', ['client_id', 'user_id']));
        self::assertTrue($this->hasIndex('oauth_provider_access_tokens', ['user_id']));
        self::assertTrue($this->hasIndex('oauth_provider_access_tokens', ['authorization_code_id']));
        self::assertTrue($this->hasIndex('oauth_provider_access_tokens', ['refresh_family_id']));
        self::assertTrue($this->hasIndex('oauth_provider_access_tokens', ['expires_at', 'revoked_at']));
        self::assertTrue($this->hasIndex('oauth_provider_access_tokens', ['revoked_at']));
        self::assertTrue($this->hasUniqueIndex('oauth_provider_refresh_tokens', ['token_hash']));
        self::assertTrue($this->hasIndex('oauth_provider_refresh_tokens', ['client_id', 'user_id']));
        self::assertTrue($this->hasIndex('oauth_provider_refresh_tokens', ['user_id']));
        self::assertTrue($this->hasIndex('oauth_provider_refresh_tokens', ['refresh_family_id']));
        self::assertTrue($this->hasIndex('oauth_provider_refresh_tokens', ['expires_at', 'revoked_at']));
        self::assertTrue($this->hasIndex('oauth_provider_refresh_tokens', ['revoked_at']));
        self::assertTrue($this->hasIndex('oauth_provider_refresh_tokens', ['rotated_at']));
        self::assertTrue($this->hasUniqueIndex('oauth_provider_token_families', ['refresh_family_id']));
        self::assertTrue($this->hasIndex('oauth_provider_token_families', ['client_id', 'user_id']));
        self::assertTrue($this->hasIndex('oauth_provider_token_families', ['user_id']));
        self::assertTrue($this->hasIndex('oauth_provider_token_families', ['authorization_code_id']));
        self::assertTrue($this->hasIndex('oauth_provider_token_families', ['revoked_at']));
    }

    public function test_it_rejects_unique_indexes_when_checking_ordinary_query_indexes(): void
    {
        Schema::create('index_probe', function (Blueprint $table): void {
            $table->id();
            $table->string('state')->unique();
        });

        self::assertFalse($this->hasIndex('index_probe', ['state']));
    }

    public function test_it_rolls_back_all_plugin_tables_in_reverse_order(): void
    {
        $this->rollbackMigrations();

        foreach (array_keys(self::EXPECTED_COLUMNS) as $table) {
            self::assertFalse(Schema::hasTable($table));
        }

        self::assertTrue(Schema::hasTable('users'));
    }

    public function test_deleting_a_client_cascades_to_all_credentials(): void
    {
        $clientId = $this->insertClient();
        $userId = $this->insertUser();
        $connection = Schema::getConnection();

        $codeId = $connection->table('oauth_provider_authorization_codes')->insertGetId([
            'code_hash' => str_repeat('c', 64),
            'client_id' => $clientId,
            'user_id' => $userId,
            'redirect_uri' => 'https://client.example/callback',
            'scopes' => '["openid"]',
            'expires_at' => '2026-11-29 12:01:00',
        ]);
        $connection->table('oauth_provider_access_tokens')->insert([
            'jti_hash' => str_repeat('d', 64),
            'client_id' => $clientId,
            'user_id' => $userId,
            'authorization_code_id' => $codeId,
            'refresh_family_id' => '00000000-0000-4000-8000-000000000011',
            'scopes' => '["openid"]',
            'expires_at' => '2026-11-29 13:00:00',
        ]);
        $connection->table('oauth_provider_refresh_tokens')->insert([
            'token_hash' => str_repeat('e', 64),
            'client_id' => $clientId,
            'user_id' => $userId,
            'refresh_family_id' => '00000000-0000-4000-8000-000000000011',
            'scopes' => '["openid"]',
            'expires_at' => '2026-12-29 12:00:00',
        ]);

        $connection->table('oauth_provider_clients')->where('id', $clientId)->delete();

        self::assertSame(0, $connection->table('oauth_provider_authorization_codes')->count());
        self::assertSame(0, $connection->table('oauth_provider_access_tokens')->count());
        self::assertSame(0, $connection->table('oauth_provider_refresh_tokens')->count());
    }

    public function test_deleting_a_user_cascades_to_all_credentials(): void
    {
        $clientId = $this->insertClient();
        $userId = $this->insertUser();
        $connection = Schema::getConnection();

        $connection->table('oauth_provider_authorization_codes')->insert([
            'code_hash' => str_repeat('c', 64),
            'client_id' => $clientId,
            'user_id' => $userId,
            'redirect_uri' => 'https://client.example/callback',
            'scopes' => '["openid"]',
            'expires_at' => '2026-11-29 12:01:00',
        ]);
        $connection->table('oauth_provider_access_tokens')->insert([
            'jti_hash' => str_repeat('d', 64),
            'client_id' => $clientId,
            'user_id' => $userId,
            'refresh_family_id' => '00000000-0000-4000-8000-000000000012',
            'scopes' => '["openid"]',
            'expires_at' => '2026-11-29 13:00:00',
        ]);
        $connection->table('oauth_provider_refresh_tokens')->insert([
            'token_hash' => str_repeat('e', 64),
            'client_id' => $clientId,
            'user_id' => $userId,
            'refresh_family_id' => '00000000-0000-4000-8000-000000000012',
            'scopes' => '["openid"]',
            'expires_at' => '2026-12-29 12:00:00',
        ]);

        $connection->table('users')->where('id', $userId)->delete();

        self::assertSame(0, $connection->table('oauth_provider_authorization_codes')->count());
        self::assertSame(0, $connection->table('oauth_provider_access_tokens')->count());
        self::assertSame(0, $connection->table('oauth_provider_refresh_tokens')->count());
        self::assertSame(1, $connection->table('oauth_provider_clients')->count());
    }

    public function test_deleting_an_authorization_code_does_not_delete_issued_access_tokens(): void
    {
        $clientId = $this->insertClient();
        $userId = $this->insertUser();
        $connection = Schema::getConnection();

        $codeId = $connection->table('oauth_provider_authorization_codes')->insertGetId([
            'code_hash' => str_repeat('c', 64),
            'client_id' => $clientId,
            'user_id' => $userId,
            'redirect_uri' => 'https://client.example/callback',
            'scopes' => '["openid"]',
            'expires_at' => '2026-11-29 12:01:00',
        ]);
        $accessTokenId = $connection->table('oauth_provider_access_tokens')->insertGetId([
            'jti_hash' => str_repeat('d', 64),
            'client_id' => $clientId,
            'user_id' => $userId,
            'authorization_code_id' => $codeId,
            'refresh_family_id' => '00000000-0000-4000-8000-000000000013',
            'scopes' => '["openid"]',
            'expires_at' => '2026-11-29 13:00:00',
        ]);

        $connection->table('oauth_provider_authorization_codes')->where('id', $codeId)->delete();

        self::assertSame(1, $connection->table('oauth_provider_access_tokens')->where('id', $accessTokenId)->count());
        self::assertNull($connection->table('oauth_provider_access_tokens')->where('id', $accessTokenId)->value('authorization_code_id'));
    }

    public function test_deleting_a_client_cascades_to_token_families_without_deleting_the_user(): void
    {
        $clientId = $this->insertClient();
        $userId = $this->insertUser();
        $connection = Schema::getConnection();
        $familyId = $connection->table('oauth_provider_token_families')->insertGetId([
            'refresh_family_id' => '00000000-0000-4000-8000-000000000020',
            'client_id' => $clientId,
            'user_id' => $userId,
        ]);

        $connection->table('oauth_provider_clients')->where('id', $clientId)->delete();

        self::assertSame(0, $connection->table('oauth_provider_token_families')->where('id', $familyId)->count());
        self::assertSame(1, $connection->table('users')->where('id', $userId)->count());
    }

    public function test_token_families_cascade_with_clients_and_users_but_outlive_codes(): void
    {
        $clientId = $this->insertClient();
        $userId = $this->insertUser();
        $connection = Schema::getConnection();
        $codeId = $connection->table('oauth_provider_authorization_codes')->insertGetId([
            'code_hash' => str_repeat('c', 64),
            'client_id' => $clientId,
            'user_id' => $userId,
            'redirect_uri' => 'https://client.example/callback',
            'scopes' => '["openid"]',
            'expires_at' => '2026-11-29 12:01:00',
        ]);
        $familyId = $connection->table('oauth_provider_token_families')->insertGetId([
            'refresh_family_id' => '00000000-0000-4000-8000-000000000021',
            'client_id' => $clientId,
            'user_id' => $userId,
            'authorization_code_id' => $codeId,
        ]);

        $connection->table('oauth_provider_authorization_codes')->where('id', $codeId)->delete();

        self::assertSame(1, $connection->table('oauth_provider_token_families')->where('id', $familyId)->count());
        self::assertNull($connection->table('oauth_provider_token_families')->where('id', $familyId)->value('authorization_code_id'));

        $connection->table('users')->where('id', $userId)->delete();

        self::assertSame(0, $connection->table('oauth_provider_token_families')->where('id', $familyId)->count());
    }

    private function hasUniqueIndex(string $table, array $columns): bool
    {
        foreach (Schema::getIndexes($table) as $index) {
            if ($index['unique'] && $index['columns'] === $columns) {
                return true;
            }
        }

        return false;
    }

    private function hasIndex(string $table, array $columns): bool
    {
        foreach (Schema::getIndexes($table) as $index) {
            if (! $index['unique'] && $index['columns'] === $columns) {
                return true;
            }
        }

        return false;
    }
}
