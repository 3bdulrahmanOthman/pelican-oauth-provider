<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Models;

use Illuminate\Support\Facades\Schema;
use InvalidArgumentException;
use PanelAuth\OAuthProvider\Models\AccessToken;
use PanelAuth\OAuthProvider\Models\AuthorizationCode;
use PanelAuth\OAuthProvider\Models\OAuthClient;
use PanelAuth\OAuthProvider\Models\RefreshToken;
use PanelAuth\OAuthProvider\Tests\Support\DatabaseTestCase;

final class CredentialPersistenceTest extends DatabaseTestCase
{
    public function test_it_hashes_a_client_secret_on_normal_model_creation(): void
    {
        $attributes = $this->clientAttributes();
        unset($attributes['secret_hash']);
        $attributes['secret'] = str_repeat('s', 43);
        $attributes['id'] = 999;

        $client = OAuthClient::create($attributes);
        $expectedHash = hash('sha256', $attributes['secret']);
        $storedHash = Schema::getConnection()->table('oauth_provider_clients')
            ->where('id', $client->getKey())
            ->value('secret_hash');

        self::assertNotSame(999, $client->getKey());
        self::assertSame($expectedHash, $client->secret_hash);
        self::assertSame($expectedHash, $storedHash);
        self::assertNotSame($attributes['secret'], $storedHash);
        self::assertArrayNotHasKey('secret', $client->toArray());
        self::assertArrayNotHasKey('secret_hash', $client->toArray());
    }

    public function test_it_hashes_an_authorization_code_on_normal_model_creation(): void
    {
        $clientId = $this->makeClient()->getKey();
        $userId = $this->insertUser();
        $attributes = $this->authorizationCodeAttributes($clientId, $userId);
        unset($attributes['code_hash']);
        $attributes['code'] = 'raw-authorization-code';

        $code = AuthorizationCode::create($attributes);
        $expectedHash = hash('sha256', $attributes['code']);
        $storedHash = Schema::getConnection()->table('oauth_provider_authorization_codes')
            ->where('id', $code->getKey())
            ->value('code_hash');

        self::assertSame($expectedHash, $code->code_hash);
        self::assertSame($expectedHash, $storedHash);
        self::assertNotSame($attributes['code'], $storedHash);
        self::assertArrayNotHasKey('code', $code->toArray());
        self::assertArrayNotHasKey('code_hash', $code->toArray());
    }

    public function test_it_hashes_an_access_token_jti_on_normal_model_creation(): void
    {
        $clientId = $this->makeClient()->getKey();
        $userId = $this->insertUser();
        $attributes = $this->accessTokenAttributes($clientId, $userId);
        unset($attributes['jti_hash']);
        $attributes['jti'] = 'raw-access-token-jti';

        $token = AccessToken::create($attributes);
        $expectedHash = hash('sha256', $attributes['jti']);
        $storedHash = Schema::getConnection()->table('oauth_provider_access_tokens')
            ->where('id', $token->getKey())
            ->value('jti_hash');

        self::assertSame($expectedHash, $token->jti_hash);
        self::assertSame($expectedHash, $storedHash);
        self::assertNotSame($attributes['jti'], $storedHash);
        self::assertArrayNotHasKey('jti', $token->toArray());
        self::assertArrayNotHasKey('jti_hash', $token->toArray());
    }

    public function test_it_hashes_a_refresh_token_on_normal_model_creation(): void
    {
        $clientId = $this->makeClient()->getKey();
        $userId = $this->insertUser();
        $attributes = $this->refreshTokenAttributes($clientId, $userId);
        unset($attributes['token_hash']);
        $attributes['token'] = 'raw-refresh-token';

        $token = RefreshToken::create($attributes);
        $expectedHash = hash('sha256', $attributes['token']);
        $storedHash = Schema::getConnection()->table('oauth_provider_refresh_tokens')
            ->where('id', $token->getKey())
            ->value('token_hash');

        self::assertSame($expectedHash, $token->token_hash);
        self::assertSame($expectedHash, $storedHash);
        self::assertNotSame($attributes['token'], $storedHash);
        self::assertArrayNotHasKey('token', $token->toArray());
        self::assertArrayNotHasKey('token_hash', $token->toArray());
    }

    public function test_it_rejects_raw_values_in_every_persisted_hash_column(): void
    {
        $clientId = $this->makeClient()->getKey();
        $userId = $this->insertUser();
        $models = [
            [new OAuthClient, array_merge($this->clientAttributes(), ['client_id' => str_repeat('b', 43), 'secret_hash' => 'raw-client-secret'])],
            [new AuthorizationCode, array_merge($this->authorizationCodeAttributes($clientId, $userId), ['code_hash' => 'raw-authorization-code'])],
            [new AccessToken, array_merge($this->accessTokenAttributes($clientId, $userId), ['jti_hash' => 'raw-access-token-jti'])],
            [new RefreshToken, array_merge($this->refreshTokenAttributes($clientId, $userId), ['token_hash' => 'raw-refresh-token'])],
        ];

        foreach ($models as [$model, $attributes]) {
            try {
                $model->forceFill($attributes)->save();
                self::fail($model::class.' accepted a raw credential hash.');
            } catch (InvalidArgumentException) {
                self::assertSame(0, Schema::getConnection()->table($model->getTable())->where($model->getKeyName(), $model->getKey())->count());
            }
        }
    }
}
