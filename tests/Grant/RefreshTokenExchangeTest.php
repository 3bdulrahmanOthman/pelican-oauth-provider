<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Grant;

use App\Models\User;
use Illuminate\Support\Facades\Schema;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\RequestEvent;
use PanelAuth\OAuthProvider\Models\AccessToken;
use PanelAuth\OAuthProvider\Models\RefreshToken;
use PanelAuth\OAuthProvider\Tests\Support\LeagueServerTestCase;
use RuntimeException;

final class RefreshTokenExchangeTest extends LeagueServerTestCase
{
    public function test_it_rotates_refresh_tokens_and_revokes_the_previous_access_token(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $userUuid = User::query()->findOrFail($userId)->uuid;
        $code = $this->issueAuthorizationCode($client, $userUuid);
        $initialPayload = $this->responsePayload($this->respondToTokenRequest(
            $this->authorizationCodeTokenRequest($client, $code),
        ));
        $initialAccessToken = AccessToken::query()->sole();
        $initialRefreshToken = RefreshToken::query()->sole();

        $response = $this->respondToTokenRequest($this->tokenRequest([
            'grant_type' => 'refresh_token',
            'client_id' => $client->client_id,
            'client_secret' => str_repeat('s', 43),
            'refresh_token' => $initialPayload['refresh_token'],
        ]));

        self::assertSame(200, $response->getStatusCode());
        $payload = $this->responsePayload($response);
        self::assertIsString($payload['access_token']);
        self::assertIsString($payload['refresh_token']);
        self::assertNotSame($initialPayload['access_token'], $payload['access_token']);
        self::assertNotSame($initialPayload['refresh_token'], $payload['refresh_token']);
        self::assertArrayNotHasKey('id_token', $payload);

        $initialAccessToken->refresh();
        $initialRefreshToken->refresh();
        self::assertTrue($initialAccessToken->isRevoked());
        self::assertTrue($initialRefreshToken->isRotated());
        self::assertFalse($initialRefreshToken->isRevoked());

        $newRefreshToken = RefreshToken::query()->whereKeyNot($initialRefreshToken->id)->sole();
        self::assertSame($initialRefreshToken->refresh_family_id, $newRefreshToken->refresh_family_id);
        self::assertTrue($newRefreshToken->isUsable());
        self::assertSame(2, AccessToken::query()->count());
        self::assertSame(2, RefreshToken::query()->count());
    }

    public function test_refresh_replay_fails_and_revokes_the_complete_token_family(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $userUuid = User::query()->findOrFail($userId)->uuid;
        $code = $this->issueAuthorizationCode($client, $userUuid);
        $initialPayload = $this->responsePayload($this->respondToTokenRequest(
            $this->authorizationCodeTokenRequest($client, $code),
        ));
        $refreshRequest = $this->tokenRequest([
            'grant_type' => 'refresh_token',
            'client_id' => $client->client_id,
            'client_secret' => str_repeat('s', 43),
            'refresh_token' => $initialPayload['refresh_token'],
        ]);
        $this->respondToTokenRequest($refreshRequest);

        try {
            $this->respondToTokenRequest($refreshRequest);
            self::fail('The refresh token replay was accepted.');
        } catch (OAuthServerException $exception) {
            self::assertSame('invalid_grant', $exception->getErrorType());
        }

        self::assertSame(2, AccessToken::query()->count());
        self::assertSame(2, RefreshToken::query()->count());
        self::assertSame(0, AccessToken::query()->whereNull('revoked_at')->count());
        self::assertSame(0, RefreshToken::query()->whereNull('revoked_at')->count());
    }

    public function test_expired_rotated_refresh_replay_still_revokes_active_descendants(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $userUuid = User::query()->findOrFail($userId)->uuid;
        $code = $this->issueAuthorizationCode($client, $userUuid);
        $initialPayload = $this->responsePayload($this->respondToTokenRequest(
            $this->authorizationCodeTokenRequest($client, $code),
        ));
        $this->respondToTokenRequest($this->tokenRequest([
            'grant_type' => 'refresh_token',
            'client_id' => $client->client_id,
            'client_secret' => str_repeat('s', 43),
            'refresh_token' => $initialPayload['refresh_token'],
        ]));
        self::assertSame(1, AccessToken::query()->whereNull('revoked_at')->count());
        self::assertSame(1, RefreshToken::query()->whereNull('rotated_at')->whereNull('revoked_at')->count());
        $expiredRefreshToken = $this->withExpiredPayload($initialPayload['refresh_token']);

        try {
            $this->respondToTokenRequest($this->tokenRequest([
                'grant_type' => 'refresh_token',
                'client_id' => $client->client_id,
                'client_secret' => str_repeat('s', 43),
                'refresh_token' => $expiredRefreshToken,
            ]));
            self::fail('The expired refresh token replay was accepted.');
        } catch (OAuthServerException $exception) {
            self::assertSame('invalid_grant', $exception->getErrorType());
        }

        self::assertSame(0, AccessToken::query()->whereNull('revoked_at')->count());
        self::assertSame(0, RefreshToken::query()->whereNull('revoked_at')->count());
    }

    public function test_expired_refresh_replay_for_another_client_does_not_revoke_the_original_family(): void
    {
        $client = $this->makeClient();
        $otherClient = $this->makeClient(['client_id' => str_repeat('b', 43)]);
        $userId = $this->insertUser();
        $userUuid = User::query()->findOrFail($userId)->uuid;
        $code = $this->issueAuthorizationCode($client, $userUuid);
        $initialPayload = $this->responsePayload($this->respondToTokenRequest(
            $this->authorizationCodeTokenRequest($client, $code),
        ));
        $this->respondToTokenRequest($this->tokenRequest([
            'grant_type' => 'refresh_token',
            'client_id' => $client->client_id,
            'client_secret' => str_repeat('s', 43),
            'refresh_token' => $initialPayload['refresh_token'],
        ]));
        $expiredRefreshToken = $this->withExpiredPayload($initialPayload['refresh_token']);

        try {
            $this->respondToTokenRequest($this->tokenRequest([
                'grant_type' => 'refresh_token',
                'client_id' => $otherClient->client_id,
                'client_secret' => str_repeat('s', 43),
                'refresh_token' => $expiredRefreshToken,
            ]));
            self::fail('The refresh token was accepted for another client.');
        } catch (OAuthServerException $exception) {
            self::assertSame('invalid_grant', $exception->getErrorType());
        }

        self::assertSame(1, AccessToken::query()->whereNull('revoked_at')->count());
        self::assertSame(1, RefreshToken::query()->whereNull('rotated_at')->whereNull('revoked_at')->count());
    }

    public function test_a_refresh_failure_rolls_back_rotation_revocation_and_new_tokens(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $userUuid = User::query()->findOrFail($userId)->uuid;
        $code = $this->issueAuthorizationCode($client, $userUuid);
        $initialPayload = $this->responsePayload($this->respondToTokenRequest(
            $this->authorizationCodeTokenRequest($client, $code),
        ));
        $initialAccessToken = AccessToken::query()->sole();
        $initialRefreshToken = RefreshToken::query()->sole();
        $this->server->getEmitter()->addListener(
            RequestEvent::REFRESH_TOKEN_ISSUED,
            static function (): void {
                throw new RuntimeException('Injected refresh persistence failure.');
            },
        );

        try {
            $this->respondToTokenRequest($this->tokenRequest([
                'grant_type' => 'refresh_token',
                'client_id' => $client->client_id,
                'client_secret' => str_repeat('s', 43),
                'refresh_token' => $initialPayload['refresh_token'],
            ]));
            self::fail('The injected refresh failure did not occur.');
        } catch (RuntimeException $exception) {
            self::assertSame('Injected refresh persistence failure.', $exception->getMessage());
        }

        $initialAccessToken->refresh();
        $initialRefreshToken->refresh();
        self::assertFalse($initialAccessToken->isRevoked());
        self::assertFalse($initialRefreshToken->isRotated());
        self::assertTrue($initialRefreshToken->isUsable());
        self::assertSame(1, Schema::getConnection()->table('oauth_provider_access_tokens')->count());
        self::assertSame(1, Schema::getConnection()->table('oauth_provider_refresh_tokens')->count());
    }
}
