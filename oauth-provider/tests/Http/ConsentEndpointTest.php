<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Http;

use Illuminate\Contracts\Encryption\Encrypter;
use Illuminate\Foundation\Http\Middleware\ValidateCsrfToken;
use Illuminate\Testing\TestResponse;
use PanelAuth\OAuthProvider\Models\AuthorizationCode;
use PanelAuth\OAuthProvider\Tests\Support\TestCsrfMiddleware;
use PHPUnit\Framework\Attributes\Test;

final class ConsentEndpointTest extends HttpTestCase
{
    private const VERIFIER = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~';

    #[Test]
    public function approval_issues_one_hashed_code_with_the_original_grant_metadata(): void
    {
        $this->travelTo(new \DateTimeImmutable('2026-11-30 12:00:00 UTC'));
        $client = $this->createClient();
        $user = $this->createUser();
        $requestId = $this->beginConsent($user);

        $this->travel(5)->minutes();

        $beforeApproval = time();
        $response = $this->actingAs($user)->post('/oauth/consent', [
            'request_id' => $requestId,
            'decision' => 'approve',
        ]);
        $afterApproval = time();

        $response->assertRedirect()->assertHeader('Cache-Control', 'no-store, private');
        self::assertSame('https://client.example/callback', $this->redirectBase($response));
        $parameters = $this->redirectParameters($response);
        self::assertSame('client-state', $parameters['state']);
        self::assertNotEmpty($parameters['code']);

        $authorizationCode = AuthorizationCode::query()->firstOrFail();
        self::assertSame($client->id, $authorizationCode->client_id);
        self::assertSame($user->id, $authorizationCode->user_id);
        self::assertSame(['openid', 'profile', 'email'], $authorizationCode->scopes);
        self::assertSame('client-nonce', $authorizationCode->nonce);
        self::assertSame('https://client.example/callback', $authorizationCode->redirect_uri);
        self::assertMatchesRegularExpression('/\A[0-9a-f]{64}\z/', $authorizationCode->code_hash);
        self::assertNotSame($parameters['code'], $authorizationCode->code_hash);
        self::assertArrayNotHasKey('code', $authorizationCode->getAttributes());
        self::assertNull($authorizationCode->authenticated_at);
        self::assertGreaterThanOrEqual($beforeApproval + 60, $authorizationCode->expires_at->getTimestamp());
        self::assertLessThanOrEqual($afterApproval + 60, $authorizationCode->expires_at->getTimestamp());
        self::assertNull(session('oauth-provider.authorization_requests')[$requestId] ?? null);
    }

    #[Test]
    public function denial_redirects_to_the_validated_client_with_state_and_no_code(): void
    {
        $this->createClient();
        $user = $this->createUser();
        $requestId = $this->beginConsent($user);

        $response = $this->actingAs($user)->post('/oauth/consent', [
            'request_id' => $requestId,
            'decision' => 'deny',
        ]);

        $response->assertRedirect()->assertHeader('Cache-Control', 'no-store, private');
        self::assertSame('https://client.example/callback', $this->redirectBase($response));
        self::assertEquals([
            'error' => 'access_denied',
            'state' => 'client-state',
        ], $this->redirectParameters($response));
        $this->actingAs($user)->post('/oauth/consent', [
            'request_id' => $requestId,
            'decision' => 'deny',
        ])->assertStatus(400)->assertJson(['error' => 'invalid_request']);
        self::assertSame(0, AuthorizationCode::query()->count());
    }

    #[Test]
    public function pending_consent_requests_are_capped_and_space_recovers_after_consumption(): void
    {
        $this->createClient();
        $user = $this->createUser();
        $requestIds = [];

        for ($index = 0; $index < 10; $index++) {
            $query = $this->query();
            $query['state'] = 'pending-state-'.$index;
            $response = $this->actingAs($user)->get('/oauth/authorize?'.http_build_query($query));
            $response->assertOk();
            $requestId = $response->viewData('requestId');
            self::assertIsString($requestId);
            $requestIds[] = $requestId;
        }

        self::assertSame($requestIds, array_keys(session('oauth-provider.authorization_requests')));

        $query = $this->query();
        $query['state'] = 'over-cap-state';
        $this->actingAs($user)->get('/oauth/authorize?'.http_build_query($query))
            ->assertBadRequest()
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertJson(['error' => 'invalid_request']);
        self::assertSame($requestIds, array_keys(session('oauth-provider.authorization_requests')));

        $this->actingAs($user)->post('/oauth/consent', [
            'request_id' => $requestIds[0],
            'decision' => 'deny',
        ])->assertRedirect();

        $query['state'] = 'after-consumption-state';
        $this->actingAs($user)->get('/oauth/authorize?'.http_build_query($query))->assertOk();
        self::assertCount(10, session('oauth-provider.authorization_requests'));
    }

    #[Test]
    public function consent_rejects_a_missing_or_invalid_csrf_token_without_consuming_the_request(): void
    {
        $this->app->instance(ValidateCsrfToken::class, new TestCsrfMiddleware($this->app, $this->app->make(Encrypter::class)));
        $this->createClient();
        $user = $this->createUser();
        $this->withSession(['_token' => 'consent-csrf-token']);
        $requestId = $this->beginConsent($user);

        $this->actingAs($user)->post('/oauth/consent', [
            '_token' => 'wrong-token',
            'request_id' => $requestId,
            'decision' => 'approve',
        ])->assertStatus(419);

        $this->actingAs($user)->post('/oauth/consent', [
            '_token' => 'consent-csrf-token',
            'request_id' => $requestId,
            'decision' => 'approve',
        ])->assertRedirect();

        self::assertSame(1, AuthorizationCode::query()->count());
    }

    #[Test]
    public function posted_oauth_metadata_cannot_replace_the_server_bound_grant(): void
    {
        $client = $this->createClient();
        $user = $this->createUser();
        $requestId = $this->beginConsent($user);

        $response = $this->actingAs($user)->post('/oauth/consent', [
            'request_id' => $requestId,
            'decision' => 'approve',
            'client_id' => str_repeat('b', 43),
            'redirect_uri' => 'https://attacker.example/callback',
            'scope' => 'admin',
            'state' => 'attacker-state',
            'code_challenge' => str_repeat('A', 43),
            'nonce' => 'attacker-nonce',
            'user_id' => $user->id + 1000,
        ]);

        self::assertSame('https://client.example/callback', $this->redirectBase($response));
        self::assertSame('client-state', $this->redirectParameters($response)['state']);
        $authorizationCode = AuthorizationCode::query()->firstOrFail();
        self::assertSame($client->id, $authorizationCode->client_id);
        self::assertSame($user->id, $authorizationCode->user_id);
        self::assertSame(['openid', 'profile', 'email'], $authorizationCode->scopes);
        self::assertSame('client-nonce', $authorizationCode->nonce);
    }

    #[Test]
    public function another_authenticated_user_cannot_consume_the_request(): void
    {
        $this->createClient();
        $requestId = $this->beginConsent($this->createUser());

        $this->actingAs($this->createUser())->post('/oauth/consent', [
            'request_id' => $requestId,
            'decision' => 'approve',
        ])->assertStatus(400)->assertJson(['error' => 'invalid_request']);

        self::assertSame(0, AuthorizationCode::query()->count());
    }

    #[Test]
    public function an_expired_consent_request_cannot_issue_a_code(): void
    {
        $this->createClient();
        $user = $this->createUser();
        $requestId = $this->beginConsent($user);

        $this->travel(10)->minutes();
        $this->travel(1)->seconds();

        $this->actingAs($user)->post('/oauth/consent', [
            'request_id' => $requestId,
            'decision' => 'approve',
        ])->assertStatus(400)->assertJson(['error' => 'invalid_request']);

        self::assertSame(0, AuthorizationCode::query()->count());
    }

    #[Test]
    public function a_consent_request_can_only_be_consumed_once(): void
    {
        $this->createClient();
        $user = $this->createUser();
        $requestId = $this->beginConsent($user);
        $payload = ['request_id' => $requestId, 'decision' => 'approve'];

        $this->actingAs($user)->post('/oauth/consent', $payload)->assertRedirect();
        $this->actingAs($user)->post('/oauth/consent', $payload)
            ->assertStatus(400)
            ->assertJson(['error' => 'invalid_request']);

        self::assertSame(1, AuthorizationCode::query()->count());
    }

    #[Test]
    public function a_revoked_client_cannot_complete_a_pending_consent(): void
    {
        $client = $this->createClient();
        $user = $this->createUser();
        $requestId = $this->beginConsent($user);
        $client->revoke();

        $this->actingAs($user)->post('/oauth/consent', [
            'request_id' => $requestId,
            'decision' => 'approve',
        ])->assertUnauthorized()->assertJson(['error' => 'invalid_client']);

        self::assertSame(0, AuthorizationCode::query()->count());
    }

    #[Test]
    public function changing_registered_redirects_invalidates_a_pending_consent(): void
    {
        $client = $this->createClient();
        $user = $this->createUser();
        $requestId = $this->beginConsent($user);
        $client->update(['redirect_uris' => ['https://client.example/new-callback']]);

        $this->actingAs($user)->post('/oauth/consent', [
            'request_id' => $requestId,
            'decision' => 'approve',
        ])->assertUnauthorized()->assertJson(['error' => 'invalid_client']);

        self::assertSame(0, AuthorizationCode::query()->count());
    }

    #[Test]
    public function removing_a_scope_from_the_client_invalidates_a_pending_consent(): void
    {
        $client = $this->createClient();
        $user = $this->createUser();
        $requestId = $this->beginConsent($user);
        $client->update(['scopes' => ['openid']]);

        $this->actingAs($user)->post('/oauth/consent', [
            'request_id' => $requestId,
            'decision' => 'approve',
        ])->assertStatus(400)->assertJson(['error' => 'invalid_scope']);

        self::assertSame(0, AuthorizationCode::query()->count());
    }

    #[Test]
    public function a_tampered_session_fingerprint_is_rejected(): void
    {
        $this->createClient();
        $user = $this->createUser();
        $requestId = $this->beginConsent($user);
        $requests = session('oauth-provider.authorization_requests');
        $requests[$requestId]['query']['state'] = 'tampered-state';
        session(['oauth-provider.authorization_requests' => $requests]);

        $this->actingAs($user)->post('/oauth/consent', [
            'request_id' => $requestId,
            'decision' => 'approve',
        ])->assertStatus(400)->assertJson(['error' => 'invalid_request']);

        self::assertSame(0, AuthorizationCode::query()->count());
    }

    #[Test]
    public function invalid_decisions_and_request_identifiers_are_rejected(): void
    {
        $this->createClient();
        $user = $this->createUser();
        $requestId = $this->beginConsent($user);

        $this->actingAs($user)->post('/oauth/consent', [
            'request_id' => $requestId,
            'decision' => 'maybe',
        ])->assertStatus(400)->assertJson(['error' => 'invalid_request']);
        $this->actingAs($user)->post('/oauth/consent', [
            'request_id' => 'not-a-request-id',
            'decision' => 'approve',
        ])->assertStatus(400)->assertJson(['error' => 'invalid_request']);

        self::assertSame(0, AuthorizationCode::query()->count());
    }

    #[Test]
    public function an_authorization_without_a_nonce_persists_no_nonce(): void
    {
        $this->createClient();
        $user = $this->createUser();
        $query = $this->query();
        unset($query['nonce']);
        $response = $this->actingAs($user)->get('/oauth/authorize?'.http_build_query($query));
        $response->assertOk();

        $this->actingAs($user)->post('/oauth/consent', [
            'request_id' => $response->viewData('requestId'),
            'decision' => 'approve',
        ])->assertRedirect();

        self::assertNull(AuthorizationCode::query()->firstOrFail()->nonce);
    }

    #[Test]
    public function an_omitted_redirect_uses_the_only_registered_redirect(): void
    {
        $this->createClient();
        $user = $this->createUser();
        $query = $this->query();
        unset($query['redirect_uri']);
        $response = $this->actingAs($user)->get('/oauth/authorize?'.http_build_query($query));
        $response->assertOk()->assertSee('https://client.example/callback');

        $consentResponse = $this->actingAs($user)->post('/oauth/consent', [
            'request_id' => $response->viewData('requestId'),
            'decision' => 'approve',
        ]);

        self::assertSame('https://client.example/callback', $this->redirectBase($consentResponse));
        self::assertSame('https://client.example/callback', AuthorizationCode::query()->firstOrFail()->redirect_uri);
    }

    /** @return array<string, string> */
    private function query(): array
    {
        return [
            'response_type' => 'code',
            'client_id' => str_repeat('a', 43),
            'redirect_uri' => 'https://client.example/callback',
            'scope' => 'openid profile email',
            'state' => 'client-state',
            'code_challenge' => rtrim(strtr(base64_encode(hash('sha256', self::VERIFIER, true)), '+/', '-_'), '='),
            'code_challenge_method' => 'S256',
            'nonce' => 'client-nonce',
        ];
    }

    private function beginConsent(object $user): string
    {
        $response = $this->actingAs($user)->get('/oauth/authorize?'.http_build_query($this->query()));
        $response->assertOk();
        $requestId = $response->viewData('requestId');
        self::assertIsString($requestId);
        self::assertMatchesRegularExpression('/\A[0-9a-f]{64}\z/', $requestId);

        return $requestId;
    }

    private function redirectBase(TestResponse $response): string
    {
        $location = $response->headers->get('Location');
        self::assertIsString($location);
        $parts = parse_url($location);
        self::assertIsArray($parts);

        return $parts['scheme'].'://'.$parts['host'].($parts['path'] ?? '');
    }

    /** @return array<string, string> */
    private function redirectParameters(TestResponse $response): array
    {
        $location = $response->headers->get('Location');
        self::assertIsString($location);
        parse_str((string) parse_url($location, PHP_URL_QUERY), $parameters);

        return $parameters;
    }
}
