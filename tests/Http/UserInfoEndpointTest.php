<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Http;

use PanelAuth\OAuthProvider\Models\AccessToken;
use PHPUnit\Framework\Attributes\Test;

final class UserInfoEndpointTest extends HttpTestCase
{
    #[Test]
    public function full_scopes_return_only_available_profile_and_email_claims(): void
    {
        $client = $this->createClient(['confidential' => false, 'secret' => null]);
        $user = $this->createUser([
            'username' => 'pelican-user',
            'email' => 'pelican@example.com',
            'language' => 'en',
            'timezone' => 'Europe/London',
        ]);
        $tokens = $this->issueTokens($client, $user);
        $tokens->assertOk();
        $accessToken = $tokens->json('access_token');
        self::assertIsString($accessToken);

        $this->withToken($accessToken)->get('/oauth/userinfo', ['Accept' => 'application/json'])
            ->assertOk()
            ->assertHeader('Content-Type', 'application/json')
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertExactJson([
                'sub' => $user->uuid,
                'preferred_username' => 'pelican-user',
                'locale' => 'en',
                'zoneinfo' => 'Europe/London',
                'email' => 'pelican@example.com',
            ]);
    }

    #[Test]
    public function post_userinfo_returns_the_same_claims_as_get_userinfo(): void
    {
        $client = $this->createClient(['confidential' => false, 'secret' => null]);
        $tokens = $this->issueTokens($client, $this->createUser());
        $tokens->assertOk();
        $accessToken = $tokens->json('access_token');
        self::assertIsString($accessToken);

        $this->withToken($accessToken)->post('/oauth/userinfo', [], ['Accept' => 'application/json'])
            ->assertOk()
            ->assertHeader('Content-Type', 'application/json')
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertJsonStructure(['sub', 'preferred_username', 'locale', 'zoneinfo', 'email'])
            ->assertJsonMissingPath('email_verified')
            ->assertJsonMissingPath('name');
    }

    #[Test]
    public function unnecessary_get_and_post_bodies_are_rejected(): void
    {
        $client = $this->createClient(['confidential' => false, 'secret' => null]);
        $tokens = $this->issueTokens($client, $this->createUser());
        $tokens->assertOk();
        $accessToken = $tokens->json('access_token');
        self::assertIsString($accessToken);

        $this->withToken($accessToken)->call('GET', '/oauth/userinfo', [], [], [], [
            'CONTENT_TYPE' => 'application/x-www-form-urlencoded',
            'HTTP_AUTHORIZATION' => 'Bearer '.$accessToken,
        ], 'unexpected=body')
            ->assertBadRequest()
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertJson(['error' => 'invalid_request']);

        $this->withToken($accessToken)->post('/oauth/userinfo', ['unexpected' => 'body'], ['Accept' => 'application/json'])
            ->assertBadRequest()
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertJson(['error' => 'invalid_request']);
    }

    #[Test]
    public function openid_alone_returns_only_the_immutable_subject(): void
    {
        $client = $this->createClient(['confidential' => false, 'secret' => null]);
        $user = $this->createUser();
        $tokens = $this->issueTokens($client, $user, ['scope' => 'openid']);
        $tokens->assertOk();
        $accessToken = $tokens->json('access_token');
        self::assertIsString($accessToken);

        $this->withToken($accessToken)->get('/oauth/userinfo', ['Accept' => 'application/json'])
            ->assertOk()
            ->assertExactJson(['sub' => $user->uuid]);
    }

    #[Test]
    public function profile_claims_are_independently_filtered_by_scope(): void
    {
        $client = $this->createClient(['confidential' => false, 'secret' => null]);
        $tokens = $this->issueTokens($client, $this->createUser(), ['scope' => 'openid profile']);
        $tokens->assertOk();
        $accessToken = $tokens->json('access_token');
        self::assertIsString($accessToken);

        $response = $this->withToken($accessToken)->get('/oauth/userinfo', ['Accept' => 'application/json']);
        $response->assertOk()->assertJsonStructure([
            'sub',
            'preferred_username',
            'locale',
            'zoneinfo',
        ]);
        $response->assertJsonMissingPath('email')->assertJsonMissingPath('email_verified');
    }

    #[Test]
    public function email_claims_are_independently_filtered_without_asserting_verification(): void
    {
        $client = $this->createClient(['confidential' => false, 'secret' => null]);
        $tokens = $this->issueTokens($client, $this->createUser(), ['scope' => 'openid email']);
        $tokens->assertOk();
        $accessToken = $tokens->json('access_token');
        self::assertIsString($accessToken);

        $response = $this->withToken($accessToken)->get('/oauth/userinfo', ['Accept' => 'application/json']);
        $response->assertOk()->assertJsonStructure(['sub', 'email']);
        $response->assertJsonMissingPath('preferred_username')
            ->assertJsonMissingPath('locale')
            ->assertJsonMissingPath('zoneinfo')
            ->assertJsonMissingPath('email_verified');
    }

    #[Test]
    public function access_tokens_without_openid_scope_are_rejected(): void
    {
        $client = $this->createClient(['confidential' => false, 'secret' => null]);
        $tokens = $this->issueTokens($client, $this->createUser(), ['scope' => 'profile email']);
        $tokens->assertOk();
        $accessToken = $tokens->json('access_token');
        self::assertIsString($accessToken);

        $response = $this->withToken($accessToken)->get('/oauth/userinfo', ['Accept' => 'application/json']);

        $response->assertForbidden()
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertHeader('WWW-Authenticate', 'Bearer realm="oauth-provider", error="insufficient_scope"')
            ->assertJson(['error' => 'insufficient_scope']);
        self::assertStringNotContainsString($accessToken, $response->getContent());
    }

    #[Test]
    public function missing_credentials_return_a_bearer_realm_challenge(): void
    {
        $response = $this->get('/oauth/userinfo', ['Accept' => 'application/json']);

        $response->assertUnauthorized()
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertHeader('WWW-Authenticate', 'Bearer realm="oauth-provider"')
            ->assertJson(['error' => 'invalid_token']);
    }

    #[Test]
    public function malformed_bearer_headers_return_generic_invalid_token_errors(): void
    {
        foreach (['Basic credential', 'Bearer', 'Bearer token extra', 'Bearer token,'] as $authorization) {
            $response = $this->withHeaders(['Authorization' => $authorization])->get('/oauth/userinfo', ['Accept' => 'application/json']);

            $response->assertUnauthorized()
                ->assertHeader('Cache-Control', 'no-store, private')
                ->assertHeader('WWW-Authenticate', 'Bearer realm="oauth-provider", error="invalid_token"')
                ->assertJson(['error' => 'invalid_token']);
            self::assertStringNotContainsString('credential', $response->getContent());
            self::assertStringNotContainsString('token extra', $response->getContent());
        }
    }

    #[Test]
    public function invalid_expired_and_revoked_tokens_return_generic_challenges(): void
    {
        $client = $this->createClient(['confidential' => false, 'secret' => null]);
        $tokens = $this->issueTokens($client, $this->createUser());
        $tokens->assertOk();
        $accessToken = $tokens->json('access_token');
        self::assertIsString($accessToken);
        $forgedToken = substr($accessToken, 0, -1).($accessToken[strlen($accessToken) - 1] === 'A' ? 'B' : 'A');

        foreach (['not-a-jwt', $forgedToken] as $invalidToken) {
            $response = $this->withToken($invalidToken)->get('/oauth/userinfo', ['Accept' => 'application/json']);
            $response->assertUnauthorized()
                ->assertHeader('WWW-Authenticate', 'Bearer realm="oauth-provider", error="invalid_token"')
                ->assertJson(['error' => 'invalid_token']);
            self::assertStringNotContainsString($invalidToken, $response->getContent());
        }

        AccessToken::query()->firstOrFail()->forceFill(['expires_at' => now()->subSecond()])->save();
        $this->withToken($accessToken)->get('/oauth/userinfo', ['Accept' => 'application/json'])->assertUnauthorized();

        AccessToken::query()->firstOrFail()->forceFill(['expires_at' => now()->addHour()])->save();
        AccessToken::query()->firstOrFail()->revoke();
        $response = $this->withToken($accessToken)->get('/oauth/userinfo', ['Accept' => 'application/json']);
        $response->assertUnauthorized()
            ->assertHeader('WWW-Authenticate', 'Bearer realm="oauth-provider", error="invalid_token"')
            ->assertJson(['error' => 'invalid_token']);
        self::assertStringNotContainsString($accessToken, $response->getContent());
        self::assertStringNotContainsString('jti', $response->getContent());
        self::assertStringNotContainsString('SQL', $response->getContent());
    }

    #[Test]
    public function access_tokens_in_query_or_form_parameters_are_not_accepted(): void
    {
        $client = $this->createClient(['confidential' => false, 'secret' => null]);
        $tokens = $this->issueTokens($client, $this->createUser());
        $tokens->assertOk();
        $accessToken = $tokens->json('access_token');
        self::assertIsString($accessToken);

        $this->get('/oauth/userinfo?access_token='.urlencode($accessToken), ['Accept' => 'application/json'])
            ->assertUnauthorized()
            ->assertHeader('WWW-Authenticate', 'Bearer realm="oauth-provider"');
        $this->post('/oauth/userinfo', ['access_token' => $accessToken], ['Accept' => 'application/json'])
            ->assertBadRequest()
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertJson(['error' => 'invalid_request']);
    }

    #[Test]
    public function revoking_the_client_invalidates_userinfo_access(): void
    {
        $client = $this->createClient(['confidential' => false, 'secret' => null]);
        $tokens = $this->issueTokens($client, $this->createUser());
        $tokens->assertOk();
        $accessToken = $tokens->json('access_token');
        self::assertIsString($accessToken);
        $client->revoke();

        $this->withToken($accessToken)->get('/oauth/userinfo', ['Accept' => 'application/json'])
            ->assertUnauthorized()
            ->assertJson(['error' => 'invalid_token']);
    }
}
