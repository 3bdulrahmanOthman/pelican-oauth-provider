<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Models;

use PanelAuth\OAuthProvider\Tests\Support\DatabaseTestCase;

final class ModelRelationshipsTest extends DatabaseTestCase
{
    public function test_a_client_exposes_its_authorization_codes_and_tokens(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $code = $this->makeAuthorizationCode($client->getKey(), $userId);
        $accessToken = $this->makeAccessToken($client->getKey(), $userId);
        $refreshToken = $this->makeRefreshToken($client->getKey(), $userId);

        self::assertSame($code->getKey(), $client->authorizationCodes()->value('id'));
        self::assertSame($accessToken->getKey(), $client->accessTokens()->value('id'));
        self::assertSame($refreshToken->getKey(), $client->refreshTokens()->value('id'));
    }

    public function test_authorization_codes_and_access_tokens_expose_their_owners_and_links(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $code = $this->makeAuthorizationCode($client->getKey(), $userId);
        $accessToken = $this->makeAccessToken($client->getKey(), $userId, [
            'authorization_code_id' => $code->getKey(),
        ]);

        self::assertSame($client->getKey(), $code->client()->value('id'));
        self::assertSame($userId, $code->user()->value('id'));
        self::assertSame($accessToken->getKey(), $code->accessTokens()->value('id'));
        self::assertSame($client->getKey(), $accessToken->client()->value('id'));
        self::assertSame($userId, $accessToken->user()->value('id'));
        self::assertSame($code->getKey(), $accessToken->authorizationCode()->value('id'));
    }

    public function test_refresh_tokens_expose_their_client_and_user(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $refreshToken = $this->makeRefreshToken($client->getKey(), $userId);

        self::assertSame($client->getKey(), $refreshToken->client()->value('id'));
        self::assertSame($userId, $refreshToken->user()->value('id'));
    }
}
