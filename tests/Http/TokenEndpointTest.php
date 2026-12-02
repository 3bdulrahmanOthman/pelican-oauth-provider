<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Http;

use Carbon\Carbon;
use Illuminate\Auth\Events\Login;
use Illuminate\Testing\TestResponse;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Token\Parser;
use Lcobucci\JWT\UnencryptedToken;
use PanelAuth\OAuthProvider\Models\AccessToken;
use PanelAuth\OAuthProvider\Models\AuthorizationCode;
use PanelAuth\OAuthProvider\Models\RefreshToken;
use PanelAuth\OAuthProvider\Models\TokenFamily;
use PanelAuth\OAuthProvider\Services\JwtTokenService;
use PHPUnit\Framework\Attributes\Test;

final class TokenEndpointTest extends HttpTestCase
{
    #[Test]
    public function authorization_code_exchange_issues_oid_c_tokens_and_hash_only_metadata(): void
    {
        $client = $this->createClient(['confidential' => false, 'secret' => null]);
        $user = $this->createUser();
        $code = $this->approveAuthorization($client, $user);
        $authorizationCode = AuthorizationCode::query()->firstOrFail();

        $response = $this->exchangeCode($client, $code);

        $response->assertOk()
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertHeader('Content-Type', 'application/json; charset=UTF-8')
            ->assertJsonStructure(['access_token', 'token_type', 'expires_in', 'refresh_token', 'scope', 'id_token'])
            ->assertJsonPath('token_type', 'Bearer')
            ->assertJsonPath('expires_in', 3600)
            ->assertJsonPath('scope', 'openid profile email');
        $accessToken = $response->json('access_token');
        $refreshToken = $response->json('refresh_token');
        $idToken = $response->json('id_token');
        self::assertIsString($accessToken);
        self::assertIsString($refreshToken);
        self::assertIsString($idToken);

        $validated = $this->app->make(JwtTokenService::class)->validateAccessToken($accessToken);
        self::assertSame($client->client_id, $validated->clientId);
        self::assertSame($user->uuid, $validated->userUuid);
        self::assertSame(['openid', 'profile', 'email'], $validated->scopes);

        $parser = new Parser(new JoseEncoder);
        $parsedAccessToken = $parser->parse($accessToken);
        self::assertInstanceOf(UnencryptedToken::class, $parsedAccessToken);
        self::assertSame('RS256', $parsedAccessToken->headers()->get('alg'));
        $parsedIdToken = $parser->parse($idToken);
        self::assertInstanceOf(UnencryptedToken::class, $parsedIdToken);
        self::assertSame('RS256', $parsedIdToken->headers()->get('alg'));
        self::assertSame('https://panel.example', $parsedIdToken->claims()->get('iss'));
        self::assertSame($user->uuid, $parsedIdToken->claims()->get('sub'));
        self::assertSame([$client->client_id], $parsedIdToken->claims()->get('aud'));
        self::assertSame('client-nonce', $parsedIdToken->claims()->get('nonce'));
        self::assertFalse($parsedIdToken->claims()->has('auth_time'));
        self::assertNull($authorizationCode->authenticated_at);
        self::assertSame(300, $parsedIdToken->claims()->get('exp')->getTimestamp() - $parsedIdToken->claims()->get('iat')->getTimestamp());

        $authorizationCode->refresh();
        self::assertNotNull($authorizationCode->consumed_at);
        self::assertArrayNotHasKey('code', $authorizationCode->getAttributes());

        $storedAccessToken = AccessToken::query()->firstOrFail();
        self::assertSame(hash('sha256', $validated->jti), $storedAccessToken->jti_hash);
        self::assertSame($client->id, $storedAccessToken->client_id);
        self::assertSame($user->id, $storedAccessToken->user_id);
        self::assertSame($authorizationCode->id, $storedAccessToken->authorization_code_id);
        self::assertSame(['openid', 'profile', 'email'], $storedAccessToken->scopes);
        self::assertSame('client-nonce', $storedAccessToken->nonce);
        self::assertArrayNotHasKey('jti', $storedAccessToken->getAttributes());

        $storedRefreshToken = RefreshToken::query()->firstOrFail();
        self::assertMatchesRegularExpression('/\A[0-9a-f]{64}\z/', $storedRefreshToken->token_hash);
        self::assertNotSame($refreshToken, $storedRefreshToken->token_hash);
        self::assertArrayNotHasKey('token', $storedRefreshToken->getAttributes());
        self::assertSame($storedAccessToken->refresh_family_id, $storedRefreshToken->refresh_family_id);
        self::assertSame(1, TokenFamily::query()->count());
    }

    #[Test]
    public function an_invalid_pkce_verifier_does_not_consume_the_code_or_issue_tokens(): void
    {
        $client = $this->createClient(['confidential' => false, 'secret' => null]);
        $code = $this->approveAuthorization($client, $this->createUser());

        $this->exchangeCode($client, $code, ['code_verifier' => str_repeat('z', 50)])
            ->assertBadRequest()
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertJson(['error' => 'invalid_grant']);

        $authorizationCode = AuthorizationCode::query()->firstOrFail();
        self::assertNull($authorizationCode->consumed_at);
        self::assertSame(0, AccessToken::query()->count());
        self::assertSame(0, RefreshToken::query()->count());

        $this->exchangeCode($client, $code)->assertOk();
        self::assertSame(1, AccessToken::query()->count());
    }

    #[Test]
    public function a_mismatched_redirect_or_tampered_code_is_rejected_without_issuance(): void
    {
        $client = $this->createClient(['confidential' => false, 'secret' => null]);
        $code = $this->approveAuthorization($client, $this->createUser());

        $this->exchangeCode($client, $code, ['redirect_uri' => 'https://attacker.example/callback'])
            ->assertBadRequest()
            ->assertJson(['error' => 'invalid_request']);
        $this->exchangeCode($client, 'not-a-league-payload')
            ->assertBadRequest()
            ->assertJson(['error' => 'invalid_request']);

        self::assertNull(AuthorizationCode::query()->firstOrFail()->consumed_at);
        self::assertSame(0, AccessToken::query()->count());
        self::assertSame(0, RefreshToken::query()->count());
    }

    #[Test]
    public function an_expired_authorization_code_cannot_be_exchanged(): void
    {
        $client = $this->createClient(['confidential' => false, 'secret' => null]);
        $code = $this->approveAuthorization($client, $this->createUser());
        AuthorizationCode::query()->firstOrFail()->update(['expires_at' => now()->subSecond()]);

        $this->exchangeCode($client, $code)
            ->assertBadRequest()
            ->assertJson(['error' => 'invalid_grant']);

        self::assertSame(0, AccessToken::query()->count());
        self::assertSame(0, RefreshToken::query()->count());
    }

    #[Test]
    public function authorization_code_replay_revokes_the_entire_token_family(): void
    {
        $client = $this->createClient(['confidential' => false, 'secret' => null]);
        $code = $this->approveAuthorization($client, $this->createUser());
        $payload = $this->codePayload($client, $code);
        $this->post('/oauth/token', $payload)->assertOk();

        $this->post('/oauth/token', $payload)
            ->assertBadRequest()
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertJson(['error' => 'invalid_grant']);

        self::assertSame(1, AccessToken::query()->whereNotNull('revoked_at')->count());
        self::assertSame(1, RefreshToken::query()->whereNotNull('revoked_at')->count());
        self::assertNotNull(TokenFamily::query()->firstOrFail()->revoked_at);
    }

    #[Test]
    public function refresh_tokens_rotate_without_a_new_id_token_and_replay_revokes_the_family(): void
    {
        $client = $this->createClient(['confidential' => false, 'secret' => null]);
        $code = $this->approveAuthorization($client, $this->createUser());
        $initial = $this->exchangeCode($client, $code)->assertOk();
        $firstRefreshToken = $initial->json('refresh_token');
        self::assertIsString($firstRefreshToken);
        $familyId = TokenFamily::query()->firstOrFail()->refresh_family_id;

        $rotated = $this->post('/oauth/token', [
            'grant_type' => 'refresh_token',
            'client_id' => $client->client_id,
            'refresh_token' => $firstRefreshToken,
        ]);
        $rotated->assertOk()
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertJsonPath('token_type', 'Bearer')
            ->assertJsonPath('expires_in', 3600)
            ->assertJsonPath('scope', 'openid profile email')
            ->assertJsonMissingPath('id_token');
        $secondRefreshToken = $rotated->json('refresh_token');
        self::assertIsString($secondRefreshToken);
        self::assertNotSame($firstRefreshToken, $secondRefreshToken);
        self::assertSame(2, AccessToken::query()->count());
        self::assertSame(2, RefreshToken::query()->count());
        self::assertNotNull(RefreshToken::query()->orderBy('id')->firstOrFail()->rotated_at);

        $this->post('/oauth/token', [
            'grant_type' => 'refresh_token',
            'client_id' => $client->client_id,
            'refresh_token' => $firstRefreshToken,
        ])->assertBadRequest()->assertJson(['error' => 'invalid_grant']);

        self::assertSame(2, AccessToken::query()->whereNotNull('revoked_at')->count());
        self::assertSame(2, RefreshToken::query()->whereNotNull('revoked_at')->count());
        $family = TokenFamily::query()->where('refresh_family_id', $familyId)->firstOrFail();
        self::assertNotNull($family->revoked_at);
    }

    #[Test]
    public function confidential_clients_require_the_correct_secret_without_consuming_failed_codes(): void
    {
        $client = $this->createClient();
        $code = $this->approveAuthorization($client, $this->createUser());

        $this->exchangeCode($client, $code, ['client_secret' => str_repeat('x', 43)])
            ->assertUnauthorized()
            ->assertJson(['error' => 'invalid_client']);
        $this->exchangeCode($client, $code)
            ->assertUnauthorized()
            ->assertJson(['error' => 'invalid_client']);
        self::assertNull(AuthorizationCode::query()->firstOrFail()->consumed_at);

        $this->exchangeCode($client, $code, ['client_secret' => str_repeat('s', 43)])->assertOk();
        self::assertSame(1, AccessToken::query()->count());
    }

    #[Test]
    public function confidential_client_basic_authentication_without_a_secret_returns_invalid_client(): void
    {
        $client = $this->createClient();
        $code = $this->approveAuthorization($client, $this->createUser());
        $payload = $this->codePayload($client, $code);
        unset($payload['client_id'], $payload['client_secret']);

        $this->withHeaders([
            'Authorization' => 'Basic '.base64_encode($client->client_id.':'),
        ])->post('/oauth/token', $payload)
            ->assertUnauthorized()
            ->assertHeader('WWW-Authenticate', 'Basic realm="OAuth"')
            ->assertJson(['error' => 'invalid_client']);

        self::assertNull(AuthorizationCode::query()->firstOrFail()->consumed_at);
    }

    #[Test]
    public function confidential_refresh_grants_without_a_secret_return_invalid_client(): void
    {
        $client = $this->createClient();
        $initial = $this->exchangeCode(
            $client,
            $this->approveAuthorization($client, $this->createUser()),
            ['client_secret' => str_repeat('s', 43)],
        )->assertOk();
        $refreshToken = $initial->json('refresh_token');
        self::assertIsString($refreshToken);

        $this->post('/oauth/token', [
            'grant_type' => 'refresh_token',
            'client_id' => $client->client_id,
            'refresh_token' => $refreshToken,
        ])->assertUnauthorized()
            ->assertJson(['error' => 'invalid_client']);
    }

    #[Test]
    public function json_token_requests_do_not_consume_authorization_codes(): void
    {
        $client = $this->createClient(['confidential' => false, 'secret' => null]);
        $code = $this->approveAuthorization($client, $this->createUser());

        $this->postJson('/oauth/token', $this->codePayload($client, $code))
            ->assertBadRequest()
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertJson(['error' => 'invalid_request']);

        self::assertNull(AuthorizationCode::query()->firstOrFail()->consumed_at);
        self::assertSame(0, AccessToken::query()->count());
        $this->exchangeCode($client, $code)->assertOk();
    }

    #[Test]
    public function token_credentials_in_query_strings_are_rejected_without_consuming_the_code(): void
    {
        $client = $this->createClient();
        $code = $this->approveAuthorization($client, $this->createUser());
        $payload = array_replace($this->codePayload($client, $code), [
            'client_secret' => str_repeat('s', 43),
        ]);
        $query = http_build_query([
            'client_id' => $client->client_id,
            'client_secret' => str_repeat('s', 43),
        ]);

        $this->post('/oauth/token?'.$query, $payload)
            ->assertBadRequest()
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertJson(['error' => 'invalid_request']);

        self::assertNull(AuthorizationCode::query()->firstOrFail()->consumed_at);
        self::assertSame(0, AccessToken::query()->count());
        self::assertSame(0, RefreshToken::query()->count());

        $this->post('/oauth/token', $payload)->assertOk();
    }

    #[Test]
    public function basic_and_body_client_authentication_cannot_be_combined(): void
    {
        $client = $this->createClient(['confidential' => false, 'secret' => null]);
        $code = $this->approveAuthorization($client, $this->createUser());
        $credentials = base64_encode($client->client_id.':');

        $this->post('/oauth/token', $this->codePayload($client, $code), [
            'Authorization' => 'Basic '.$credentials,
        ])->assertBadRequest()
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertJson(['error' => 'invalid_request']);

        self::assertNull(AuthorizationCode::query()->firstOrFail()->consumed_at);
        self::assertSame(0, AccessToken::query()->count());
        $this->exchangeCode($client, $code)->assertOk();
    }

    #[Test]
    public function unsupported_grants_and_malformed_parameters_return_generic_protocol_errors(): void
    {
        foreach (['password', 'client_credentials', 'implicit', 'urn:ietf:params:oauth:grant-type:device_code'] as $grantType) {
            $this->post('/oauth/token', ['grant_type' => $grantType])
                ->assertBadRequest()
                ->assertHeader('Cache-Control', 'no-store, private')
                ->assertJson(['error' => 'unsupported_grant_type']);
        }

        $response = $this->post('/oauth/token', ['grant_type' => 'authorization_code', 'client_id' => ['client']]);
        $response->assertBadRequest()->assertJson(['error' => 'invalid_request']);
        self::assertSame(['error', 'error_description'], array_keys($response->json()));
        $body = $response->getContent();
        self::assertIsString($body);
        self::assertStringNotContainsString('SQLSTATE', $body);
        self::assertStringNotContainsString('league', strtolower($body));
        self::assertStringNotContainsString('vendor', $body);
        self::assertStringNotContainsString('stack trace', strtolower($body));
    }

    #[Test]
    public function id_tokens_include_the_verified_authentication_time_from_the_user_session(): void
    {
        $client = $this->createClient(['confidential' => false, 'secret' => null]);
        $user = $this->createUser();
        Carbon::setTestNow('2026-11-29 12:00:00');
        event(new Login('web', $user, false));
        $code = $this->approveAuthorization($client, $user);

        self::assertSame(
            Carbon::parse('2026-11-29 12:00:00')->getTimestamp(),
            AuthorizationCode::query()->firstOrFail()->authenticated_at?->getTimestamp(),
        );

        $response = $this->exchangeCode($client, $code)->assertOk();
        $idToken = $response->json('id_token');
        self::assertIsString($idToken);
        $parsed = (new Parser(new JoseEncoder))->parse($idToken);
        self::assertInstanceOf(UnencryptedToken::class, $parsed);
        self::assertSame(
            Carbon::parse('2026-11-29 12:00:00')->getTimestamp(),
            $parsed->claims()->get('auth_time'),
        );
    }

    #[Test]
    public function id_tokens_preserve_the_exact_nonce_without_fabricating_authentication_time(): void
    {
        $client = $this->createClient(['confidential' => false, 'secret' => null]);
        $nonce = '  client nonce with spaces  ';
        $code = $this->approveAuthorization($client, $this->createUser(), ['nonce' => $nonce]);

        $response = $this->exchangeCode($client, $code)->assertOk();
        $idToken = $response->json('id_token');
        self::assertIsString($idToken);
        $parsed = (new Parser(new JoseEncoder))->parse($idToken);
        self::assertInstanceOf(UnencryptedToken::class, $parsed);
        self::assertSame($nonce, $parsed->claims()->get('nonce'));
        self::assertFalse($parsed->claims()->has('auth_time'));
    }

    #[Test]
    public function a_non_openid_authorization_does_not_issue_an_id_token(): void
    {
        $client = $this->createClient([
            'confidential' => false,
            'secret' => null,
            'scopes' => ['profile', 'email'],
        ]);
        $code = $this->approveAuthorization($client, $this->createUser());

        $this->exchangeCode($client, $code)
            ->assertOk()
            ->assertJsonPath('scope', 'profile email')
            ->assertJsonMissingPath('id_token');
    }

    /** @param array<string, mixed> $overrides */
    private function exchangeCode(object $client, string $code, array $overrides = []): TestResponse
    {
        return $this->post('/oauth/token', array_replace($this->codePayload($client, $code), $overrides));
    }

    /** @return array<string, string> */
    private function codePayload(object $client, string $code): array
    {
        return [
            'grant_type' => 'authorization_code',
            'client_id' => $client->client_id,
            'redirect_uri' => $client->redirect_uris[0],
            'code' => $code,
            'code_verifier' => self::CODE_VERIFIER,
        ];
    }
}
