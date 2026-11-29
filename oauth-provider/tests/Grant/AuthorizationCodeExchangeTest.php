<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Grant;

use App\Models\User;
use Illuminate\Support\Facades\Schema;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\RequestEvent;
use PanelAuth\OAuthProvider\Models\AccessToken;
use PanelAuth\OAuthProvider\Models\AuthorizationCode;
use PanelAuth\OAuthProvider\Models\RefreshToken;
use PanelAuth\OAuthProvider\Tests\Support\LeagueServerTestCase;
use PHPUnit\Framework\Attributes\DataProvider;
use RuntimeException;

final class AuthorizationCodeExchangeTest extends LeagueServerTestCase
{
    public function test_it_exchanges_a_code_and_persists_the_expected_token_metadata(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $userUuid = User::query()->findOrFail($userId)->uuid;
        $code = $this->issueAuthorizationCode($client, $userUuid);
        self::assertTrue(AuthorizationCode::query()->sole()->isUsable());

        $response = $this->respondToTokenRequest($this->authorizationCodeTokenRequest($client, $code));

        self::assertSame(200, $response->getStatusCode());
        $payload = $this->responsePayload($response);
        self::assertSame('Bearer', $payload['token_type']);
        self::assertIsString($payload['access_token']);
        self::assertIsString($payload['refresh_token']);
        self::assertIsString($payload['id_token']);

        $authorizationCode = AuthorizationCode::query()->sole();
        self::assertTrue($authorizationCode->isConsumed());
        self::assertFalse($authorizationCode->isRevoked());

        $accessToken = AccessToken::query()->sole();
        $refreshToken = RefreshToken::query()->sole();
        self::assertSame($authorizationCode->id, $accessToken->authorization_code_id);
        self::assertSame($accessToken->refresh_family_id, $refreshToken->refresh_family_id);
        self::assertSame(['openid', 'profile'], $accessToken->scopes);
        self::assertSame(['openid', 'profile'], $refreshToken->scopes);
        self::assertSame('nonce-value', $accessToken->nonce);
        self::assertNotNull($accessToken->authenticated_at);
        self::assertFalse($accessToken->isRevoked());
        self::assertTrue($refreshToken->isUsable());
    }

    public function test_grant_tokens_use_the_active_key_after_server_construction(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $userUuid = User::query()->findOrFail($userId)->uuid;
        $initialKid = $this->keyService->activeKey()->kid;
        $initialCode = $this->issueAuthorizationCode($client, $userUuid);
        $initialResponse = $this->respondToTokenRequest($this->authorizationCodeTokenRequest($client, $initialCode));
        $initialPayload = $this->responsePayload($initialResponse);
        self::assertIsString($initialPayload['access_token']);
        $this->assertAccessTokenSignature($initialPayload['access_token'], $initialKid);

        $rotatedKid = $this->keyService->rotate();
        $rotatedCode = $this->issueAuthorizationCode($client, $userUuid);
        $rotatedResponse = $this->respondToTokenRequest($this->authorizationCodeTokenRequest($client, $rotatedCode));
        $rotatedPayload = $this->responsePayload($rotatedResponse);
        self::assertIsString($rotatedPayload['access_token']);
        $this->assertAccessTokenSignature($rotatedPayload['access_token'], $rotatedKid);
        $this->assertAccessTokenSignature($initialPayload['access_token'], $initialKid);
    }

    public function test_code_replay_fails_and_revokes_the_issued_token_family(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $userUuid = User::query()->findOrFail($userId)->uuid;
        $code = $this->issueAuthorizationCode($client, $userUuid);
        $request = $this->authorizationCodeTokenRequest($client, $code);

        $this->respondToTokenRequest($request);

        try {
            $this->respondToTokenRequest($request);
            self::fail('The authorization code replay was accepted.');
        } catch (OAuthServerException $exception) {
            self::assertSame('invalid_grant', $exception->getErrorType());
        }

        self::assertSame(1, AccessToken::query()->count());
        self::assertSame(1, RefreshToken::query()->count());
        self::assertTrue(AuthorizationCode::query()->sole()->isRevoked());
        self::assertTrue(AccessToken::query()->sole()->isRevoked());
        self::assertTrue(RefreshToken::query()->sole()->isRevoked());
    }

    public function test_expired_consumed_code_replay_still_revokes_the_issued_token_family(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $userUuid = User::query()->findOrFail($userId)->uuid;
        $code = $this->issueAuthorizationCode($client, $userUuid);
        $this->respondToTokenRequest($this->authorizationCodeTokenRequest($client, $code));
        $expiredCode = $this->withExpiredPayload($code);

        try {
            $this->respondToTokenRequest($this->authorizationCodeTokenRequest($client, $expiredCode));
            self::fail('The expired authorization code replay was accepted.');
        } catch (OAuthServerException $exception) {
            self::assertSame('invalid_grant', $exception->getErrorType());
        }

        self::assertTrue(AuthorizationCode::query()->sole()->isRevoked());
        self::assertTrue(AccessToken::query()->sole()->isRevoked());
        self::assertTrue(RefreshToken::query()->sole()->isRevoked());
    }

    public function test_expired_code_replay_for_another_client_does_not_revoke_the_original_family(): void
    {
        $client = $this->makeClient();
        $otherClient = $this->makeClient(['client_id' => str_repeat('b', 43)]);
        $userId = $this->insertUser();
        $userUuid = User::query()->findOrFail($userId)->uuid;
        $code = $this->issueAuthorizationCode($client, $userUuid);
        $this->respondToTokenRequest($this->authorizationCodeTokenRequest($client, $code));
        $expiredCode = $this->withExpiredPayload($code);

        try {
            $this->respondToTokenRequest($this->authorizationCodeTokenRequest($otherClient, $expiredCode));
            self::fail('The authorization code was accepted for another client.');
        } catch (OAuthServerException $exception) {
            self::assertSame('invalid_request', $exception->getErrorType());
        }

        self::assertFalse(AuthorizationCode::query()->sole()->isRevoked());
        self::assertFalse(AccessToken::query()->sole()->isRevoked());
        self::assertFalse(RefreshToken::query()->sole()->isRevoked());
    }

    public function test_client_authentication_precedes_the_required_code_verifier_check(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $userUuid = User::query()->findOrFail($userId)->uuid;
        $code = $this->issueAuthorizationCode($client, $userUuid);

        try {
            $this->respondToTokenRequest($this->tokenRequest([
                'grant_type' => 'authorization_code',
                'client_id' => $client->client_id,
                'client_secret' => str_repeat('x', 43),
                'code' => $code,
                'redirect_uri' => 'https://client.example/callback',
            ]));
            self::fail('The invalid client secret was accepted.');
        } catch (OAuthServerException $exception) {
            self::assertSame('invalid_client', $exception->getErrorType());
        }

        self::assertTrue(AuthorizationCode::query()->sole()->isUsable());
    }

    public function test_an_incorrect_pkce_verifier_does_not_consume_the_code_or_issue_tokens(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $userUuid = User::query()->findOrFail($userId)->uuid;
        $code = $this->issueAuthorizationCode($client, $userUuid);
        $request = $this->authorizationCodeTokenRequest($client, $code, [
            'code_verifier' => str_repeat('b', 43),
        ]);

        try {
            $this->respondToTokenRequest($request);
            self::fail('The incorrect PKCE verifier was accepted.');
        } catch (OAuthServerException $exception) {
            self::assertSame('invalid_grant', $exception->getErrorType());
        }

        self::assertSame(0, Schema::getConnection()->table('oauth_provider_access_tokens')->count());
        self::assertSame(0, Schema::getConnection()->table('oauth_provider_refresh_tokens')->count());
        self::assertTrue(AuthorizationCode::query()->sole()->isUsable());
    }

    #[DataProvider('invalidPublicClientReplayProofs')]
    public function test_invalid_public_client_replay_proof_does_not_revoke_the_issued_family(array $proof, string $expectedError): void
    {
        $client = $this->makeClient(['confidential' => false, 'secret' => null]);
        $userId = $this->insertUser();
        $userUuid = User::query()->findOrFail($userId)->uuid;
        $code = $this->issueAuthorizationCode($client, $userUuid);
        $this->respondToTokenRequest($this->authorizationCodeTokenRequest($client, $code, ['client_secret' => '']));
        $authorizationCode = AuthorizationCode::query()->sole();
        $accessToken = AccessToken::query()->sole();
        $refreshToken = RefreshToken::query()->sole();

        try {
            $this->respondToTokenRequest($this->tokenRequest(array_merge([
                'grant_type' => 'authorization_code',
                'client_id' => $client->client_id,
                'code' => $code,
                'redirect_uri' => 'https://client.example/callback',
            ], $proof)));
            self::fail('The public-client replay without valid proof was accepted.');
        } catch (OAuthServerException $exception) {
            self::assertSame($expectedError, $exception->getErrorType());
        }

        $authorizationCode->refresh();
        $accessToken->refresh();
        $refreshToken->refresh();
        self::assertTrue($authorizationCode->isConsumed());
        self::assertFalse($authorizationCode->isRevoked());
        self::assertFalse($accessToken->isRevoked());
        self::assertFalse($refreshToken->isRevoked());
        self::assertSame(1, AccessToken::query()->count());
        self::assertSame(1, RefreshToken::query()->count());
    }

    public static function invalidPublicClientReplayProofs(): array
    {
        return [
            'missing verifier' => [[], 'invalid_request'],
            'incorrect verifier' => [['code_verifier' => str_repeat('b', 43)], 'invalid_grant'],
            'wrong redirect URI' => [[
                'redirect_uri' => 'https://attacker.example/callback',
                'code_verifier' => str_repeat('a', 43),
            ], 'invalid_request'],
        ];
    }

    public function test_valid_public_client_code_replay_revokes_the_issued_family(): void
    {
        $client = $this->makeClient(['confidential' => false, 'secret' => null]);
        $userId = $this->insertUser();
        $userUuid = User::query()->findOrFail($userId)->uuid;
        $code = $this->issueAuthorizationCode($client, $userUuid);
        $request = $this->authorizationCodeTokenRequest($client, $code, ['client_secret' => '']);
        $this->respondToTokenRequest($request);

        try {
            $this->respondToTokenRequest($request);
            self::fail('The valid public-client authorization code replay was accepted.');
        } catch (OAuthServerException $exception) {
            self::assertSame('invalid_grant', $exception->getErrorType());
        }

        self::assertTrue(AuthorizationCode::query()->sole()->isRevoked());
        self::assertTrue(AccessToken::query()->sole()->isRevoked());
        self::assertTrue(RefreshToken::query()->sole()->isRevoked());
    }

    public function test_a_failure_after_token_persistence_rolls_back_the_entire_exchange(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $userUuid = User::query()->findOrFail($userId)->uuid;
        $code = $this->issueAuthorizationCode($client, $userUuid);
        $this->server->getEmitter()->addListener(
            RequestEvent::REFRESH_TOKEN_ISSUED,
            static function (): void {
                throw new RuntimeException('Injected token persistence failure.');
            },
        );

        try {
            $this->respondToTokenRequest($this->authorizationCodeTokenRequest($client, $code));
            self::fail('The injected exchange failure did not occur.');
        } catch (RuntimeException $exception) {
            self::assertSame('Injected token persistence failure.', $exception->getMessage());
        }

        self::assertSame(0, Schema::getConnection()->table('oauth_provider_access_tokens')->count());
        self::assertSame(0, Schema::getConnection()->table('oauth_provider_refresh_tokens')->count());
        self::assertTrue(AuthorizationCode::query()->sole()->isUsable());
    }
}
