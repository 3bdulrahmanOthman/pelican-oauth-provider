<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Http;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use PanelAuth\OAuthProvider\Http\Controllers\RevocationController;
use PanelAuth\OAuthProvider\Http\OAuthErrorResponder;
use PanelAuth\OAuthProvider\Http\Psr7HttpAdapter;
use PanelAuth\OAuthProvider\Models\AccessToken;
use PanelAuth\OAuthProvider\Models\RefreshToken;
use PanelAuth\OAuthProvider\Models\TokenFamily;
use PanelAuth\OAuthProvider\Services\OAuthClientAuthenticator;
use PanelAuth\OAuthProvider\Services\OAuthRevocationService;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Symfony\Component\HttpFoundation\Response;

final class RevocationEndpointTest extends HttpTestCase
{
    #[Test]
    public function revoking_a_refresh_token_revokes_its_entire_family(): void
    {
        $client = $this->createClient(['confidential' => false, 'secret' => null]);
        $tokens = $this->issueTokens($client, $this->createUser());
        $tokens->assertOk();
        $refreshToken = $tokens->json('refresh_token');
        $accessToken = $tokens->json('access_token');
        self::assertIsString($refreshToken);
        self::assertIsString($accessToken);

        $this->post('/oauth/revoke', [
            'client_id' => $client->client_id,
            'token' => $refreshToken,
            'token_type_hint' => 'refresh_token',
        ])->assertOk()
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertContent('');

        self::assertNotNull(TokenFamily::query()->firstOrFail()->revoked_at);
        self::assertNotNull(AccessToken::query()->firstOrFail()->revoked_at);
        self::assertNotNull(RefreshToken::query()->firstOrFail()->revoked_at);

        $this->post('/oauth/token', [
            'grant_type' => 'refresh_token',
            'client_id' => $client->client_id,
            'refresh_token' => $refreshToken,
        ])->assertBadRequest()->assertJson(['error' => 'invalid_grant']);
        $this->withToken($accessToken)->get('/oauth/userinfo', ['Accept' => 'application/json'])
            ->assertUnauthorized()
            ->assertJson(['error' => 'invalid_token']);
    }

    #[Test]
    public function revocation_credentials_in_query_strings_are_rejected_without_revoking_the_token(): void
    {
        $client = $this->createClient(['confidential' => false, 'secret' => null]);
        $tokens = $this->issueTokens($client, $this->createUser());
        $tokens->assertOk();
        $refreshToken = $tokens->json('refresh_token');
        self::assertIsString($refreshToken);
        $parameters = [
            'client_id' => $client->client_id,
            'token' => $refreshToken,
            'token_type_hint' => 'refresh_token',
        ];
        $query = http_build_query([
            'token' => $refreshToken,
            'token_type_hint' => 'refresh_token',
        ]);

        $this->post('/oauth/revoke?'.$query, $parameters)
            ->assertBadRequest()
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertJson(['error' => 'invalid_request']);

        self::assertNull(TokenFamily::query()->firstOrFail()->revoked_at);
        self::assertNull(RefreshToken::query()->firstOrFail()->revoked_at);

        $this->post('/oauth/revoke', $parameters)->assertOk();
        self::assertNotNull(TokenFamily::query()->firstOrFail()->revoked_at);
    }

    #[Test]
    public function revoking_an_access_token_does_not_revoke_its_refresh_grant(): void
    {
        $client = $this->createClient(['confidential' => false, 'secret' => null]);
        $tokens = $this->issueTokens($client, $this->createUser());
        $tokens->assertOk();
        $accessToken = $tokens->json('access_token');
        $refreshToken = $tokens->json('refresh_token');
        self::assertIsString($accessToken);
        self::assertIsString($refreshToken);

        $this->post('/oauth/revoke', [
            'client_id' => $client->client_id,
            'token' => $accessToken,
            'token_type_hint' => 'access_token',
        ])->assertOk()->assertHeader('Cache-Control', 'no-store, private');

        self::assertNotNull(AccessToken::query()->firstOrFail()->revoked_at);
        self::assertNull(TokenFamily::query()->firstOrFail()->revoked_at);
        self::assertNull(RefreshToken::query()->firstOrFail()->revoked_at);
        $this->get('/oauth/userinfo', ['Accept' => 'application/json', 'Authorization' => 'Bearer '.$accessToken])->assertUnauthorized();

        $this->post('/oauth/token', [
            'grant_type' => 'refresh_token',
            'client_id' => $client->client_id,
            'refresh_token' => $refreshToken,
        ])->assertOk()->assertJsonPath('token_type', 'Bearer');
    }

    #[Test]
    public function basic_client_authentication_decodes_form_encoded_credentials(): void
    {
        $client = $this->createClient();
        $tokens = $this->issueTokens($client, $this->createUser());
        $tokens->assertOk();
        $refreshToken = $tokens->json('refresh_token');
        self::assertIsString($refreshToken);
        $credentials = base64_encode(rawurlencode($client->client_id).':'.rawurlencode(str_repeat('s', 43)));

        $this->withHeaders(['Authorization' => 'Basic '.$credentials])
            ->post('/oauth/revoke', ['token' => $refreshToken])
            ->assertOk();

        self::assertNotNull(TokenFamily::query()->firstOrFail()->revoked_at);
    }

    #[Test]
    public function confidential_client_authentication_is_required_before_any_revocation(): void
    {
        $client = $this->createClient();
        $tokens = $this->issueTokens($client, $this->createUser());
        $tokens->assertOk();
        $refreshToken = $tokens->json('refresh_token');
        self::assertIsString($refreshToken);

        $this->post('/oauth/revoke', [
            'client_id' => $client->client_id,
            'client_secret' => str_repeat('x', 43),
            'token' => $refreshToken,
        ])->assertUnauthorized()
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertJson(['error' => 'invalid_client']);
        $this->post('/oauth/revoke', [
            'client_id' => $client->client_id,
            'token' => $refreshToken,
        ])->assertUnauthorized()
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertJson(['error' => 'invalid_client']);

        $credentials = base64_encode($client->client_id.':'.str_repeat('x', 43));
        $this->withHeaders(['Authorization' => 'Basic '.$credentials])
            ->post('/oauth/revoke', ['token' => $refreshToken])
            ->assertUnauthorized()
            ->assertHeader('WWW-Authenticate', 'Basic realm="OAuth"')
            ->assertJson(['error' => 'invalid_client']);

        self::assertNull(TokenFamily::query()->firstOrFail()->revoked_at);
        self::assertNull(RefreshToken::query()->firstOrFail()->revoked_at);
    }

    #[Test]
    #[DataProvider('crossClientTokenTypes')]
    public function cross_client_revocation_is_an_idempotent_success_without_side_effects(string $tokenType): void
    {
        $owner = $this->createClient(['confidential' => false, 'secret' => null]);
        $otherClient = $this->createClient([
            'client_id' => str_repeat('b', 43),
            'confidential' => false,
            'secret' => null,
        ]);
        $tokens = $this->issueTokens($owner, $this->createUser());
        $tokens->assertOk();
        $token = $tokens->json($tokenType);
        $accessToken = $tokens->json('access_token');
        $refreshToken = $tokens->json('refresh_token');
        self::assertIsString($token);
        self::assertIsString($accessToken);
        self::assertIsString($refreshToken);

        $response = $this->post('/oauth/revoke', [
            'client_id' => $otherClient->client_id,
            'token' => $token,
            'token_type_hint' => $tokenType,
        ]);

        $response->assertOk()
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertContent('');
        self::assertNull(TokenFamily::query()->firstOrFail()->revoked_at);
        self::assertNull(AccessToken::query()->firstOrFail()->revoked_at);
        self::assertNull(RefreshToken::query()->firstOrFail()->revoked_at);
        self::assertStringNotContainsString($token, $response->getContent());
        $this->withToken($accessToken)->get('/oauth/userinfo', ['Accept' => 'application/json'])->assertOk();
        $this->flushHeaders();
        $this->post('/oauth/token', [
            'grant_type' => 'refresh_token',
            'client_id' => $owner->client_id,
            'refresh_token' => $refreshToken,
        ])->assertOk();
    }

    /** @return iterable<string, array{string}> */
    public static function crossClientTokenTypes(): iterable
    {
        yield 'access token' => ['access_token'];
        yield 'refresh token' => ['refresh_token'];
    }

    #[Test]
    public function unknown_and_malformed_tokens_are_idempotent_successes(): void
    {
        $client = $this->createClient(['confidential' => false, 'secret' => null]);

        foreach (['not-a-token', 'defex'.str_repeat('00', 100)] as $token) {
            $this->post('/oauth/revoke', [
                'client_id' => $client->client_id,
                'token' => $token,
                'token_type_hint' => 'future_type',
            ])->assertOk()
                ->assertHeader('Cache-Control', 'no-store, private')
                ->assertContent('');
        }
    }

    #[Test]
    public function an_unsupported_hint_still_revokes_a_known_token(): void
    {
        $client = $this->createClient(['confidential' => false, 'secret' => null]);
        $tokens = $this->issueTokens($client, $this->createUser());
        $tokens->assertOk();
        $refreshToken = $tokens->json('refresh_token');
        self::assertIsString($refreshToken);

        $this->post('/oauth/revoke', [
            'client_id' => $client->client_id,
            'token' => $refreshToken,
            'token_type_hint' => 'unsupported',
        ])->assertOk();

        self::assertNotNull(TokenFamily::query()->firstOrFail()->revoked_at);
    }

    #[Test]
    public function repeated_revocation_is_idempotent_and_preserves_the_first_timestamp(): void
    {
        $client = $this->createClient(['confidential' => false, 'secret' => null]);
        $tokens = $this->issueTokens($client, $this->createUser());
        $tokens->assertOk();
        $refreshToken = $tokens->json('refresh_token');
        self::assertIsString($refreshToken);
        $parameters = ['client_id' => $client->client_id, 'token' => $refreshToken];

        $this->travel(1)->minutes();
        $this->post('/oauth/revoke', $parameters)->assertOk();
        $firstFamilyRevocation = TokenFamily::query()->firstOrFail()->revoked_at?->toIso8601String();
        $firstTokenRevocation = RefreshToken::query()->firstOrFail()->revoked_at?->toIso8601String();
        self::assertNotNull($firstFamilyRevocation);
        self::assertNotNull($firstTokenRevocation);

        $this->travel(2)->minutes();
        $this->post('/oauth/revoke', $parameters)->assertOk();

        self::assertSame($firstFamilyRevocation, TokenFamily::query()->firstOrFail()->revoked_at?->toIso8601String());
        self::assertSame($firstTokenRevocation, RefreshToken::query()->firstOrFail()->revoked_at?->toIso8601String());
    }

    #[Test]
    public function a_rotated_refresh_token_can_revoke_its_remaining_family(): void
    {
        $client = $this->createClient(['confidential' => false, 'secret' => null]);
        $initial = $this->issueTokens($client, $this->createUser());
        $initial->assertOk();
        $oldRefreshToken = $initial->json('refresh_token');
        self::assertIsString($oldRefreshToken);

        $rotated = $this->post('/oauth/token', [
            'grant_type' => 'refresh_token',
            'client_id' => $client->client_id,
            'refresh_token' => $oldRefreshToken,
        ]);
        $rotated->assertOk();
        $newRefreshToken = $rotated->json('refresh_token');
        self::assertIsString($newRefreshToken);

        $this->post('/oauth/revoke', [
            'client_id' => $client->client_id,
            'token' => $oldRefreshToken,
        ])->assertOk();

        self::assertNotNull(TokenFamily::query()->firstOrFail()->revoked_at);
        self::assertSame(0, RefreshToken::query()->whereNull('revoked_at')->count());
        self::assertSame(0, AccessToken::query()->whereNull('revoked_at')->count());
    }

    #[Test]
    public function missing_array_empty_and_oversized_parameters_are_generic_invalid_requests(): void
    {
        $client = $this->createClient(['confidential' => false, 'secret' => null]);
        $requests = [
            ['client_id' => $client->client_id],
            ['token' => 'credential'],
            ['client_id' => [$client->client_id], 'token' => 'credential'],
            ['client_id' => $client->client_id, 'token' => ['credential']],
            ['client_id' => $client->client_id, 'token' => ''],
            ['client_id' => $client->client_id, 'token' => str_repeat('a', 16385)],
        ];

        foreach ($requests as $parameters) {
            $response = $this->post('/oauth/revoke', $parameters);
            $response->assertBadRequest()
                ->assertHeader('Cache-Control', 'no-store, private')
                ->assertJson(['error' => 'invalid_request']);
            self::assertStringNotContainsString('credential', $response->getContent());
            self::assertStringNotContainsString('SQL', $response->getContent());
        }
    }

    #[Test]
    public function the_controller_reads_revocation_credentials_from_the_form_body_only(): void
    {
        $client = $this->createClient(['confidential' => false, 'secret' => null]);
        $tokens = $this->issueTokens($client, $this->createUser());
        $tokens->assertOk();
        $refreshToken = $tokens->json('refresh_token');
        self::assertIsString($refreshToken);
        $query = http_build_query([
            'token' => $refreshToken,
            'token_type_hint' => 'refresh_token',
        ]);
        $controller = $this->app->make(RevocationController::class);
        $invoke = static fn (Request $request): Response => $controller(
            $request,
            app(Psr7HttpAdapter::class),
            app(OAuthClientAuthenticator::class),
            app(OAuthRevocationService::class),
            app(OAuthErrorResponder::class),
        );

        $queryRequest = Request::create('/oauth/revoke?'.$query, 'POST', [
            'client_id' => $client->client_id,
        ], [], [], ['CONTENT_TYPE' => 'application/x-www-form-urlencoded']);
        $response = $invoke($queryRequest);

        self::assertSame(400, $response->getStatusCode());
        $payload = json_decode((string) $response->getContent(), true, 8, JSON_THROW_ON_ERROR);
        self::assertSame('invalid_request', $payload['error'] ?? null);
        self::assertNull(TokenFamily::query()->firstOrFail()->revoked_at);
        self::assertNull(RefreshToken::query()->firstOrFail()->revoked_at);

        $bodyRequest = Request::create('/oauth/revoke', 'POST', [
            'client_id' => $client->client_id,
            'token' => $refreshToken,
            'token_type_hint' => 'refresh_token',
        ], [], [], ['CONTENT_TYPE' => 'application/x-www-form-urlencoded']);
        self::assertSame(200, $invoke($bodyRequest)->getStatusCode());
        self::assertNotNull(TokenFamily::query()->firstOrFail()->revoked_at);
    }

    #[Test]
    public function revocation_authenticates_the_client_inside_a_transaction(): void
    {
        $client = $this->createClient(['confidential' => false, 'secret' => null]);
        $tokens = $this->issueTokens($client, $this->createUser());
        $tokens->assertOk();
        $refreshToken = $tokens->json('refresh_token');
        self::assertIsString($refreshToken);

        $levels = [];
        DB::listen(function ($query) use (&$levels): void {
            $sql = strtolower((string) $query->sql);

            if (str_starts_with($sql, 'select') && str_contains($sql, 'oauth_provider_clients')) {
                $levels[] = DB::connection()->transactionLevel();
            }
        });

        $this->post('/oauth/revoke', [
            'client_id' => $client->client_id,
            'token' => $refreshToken,
        ])->assertOk();

        self::assertNotEmpty($levels, 'The revocation path must read the client row.');
        self::assertContains(
            1,
            $levels,
            'The revocation client read must run inside a transaction so its row lock is real.',
        );
    }

    #[Test]
    public function json_requests_are_not_accepted_as_form_encoded_revocations(): void
    {
        $client = $this->createClient(['confidential' => false, 'secret' => null]);

        $this->postJson('/oauth/revoke', [
            'client_id' => $client->client_id,
            'token' => 'credential',
        ])->assertBadRequest()
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertJson(['error' => 'invalid_request']);
    }
}
