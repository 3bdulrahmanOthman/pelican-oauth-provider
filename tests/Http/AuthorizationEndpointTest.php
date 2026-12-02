<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Http;

use Carbon\Carbon;
use Illuminate\Auth\Events\Login;
use Illuminate\Contracts\Encryption\Encrypter;
use Illuminate\Foundation\Http\Middleware\ValidateCsrfToken;
use Illuminate\Support\Facades\Auth;
use Illuminate\Testing\TestResponse;
use PanelAuth\OAuthProvider\Models\AuthorizationCode;
use PanelAuth\OAuthProvider\Services\JwtTokenService;
use PanelAuth\OAuthProvider\Tests\Support\TestCsrfMiddleware;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;

final class AuthorizationEndpointTest extends HttpTestCase
{
    private const VERIFIER = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~';

    #[Test]
    public function a_valid_request_renders_an_explicit_consent_form_without_issuing_a_code(): void
    {
        $client = $this->createClient(['name' => 'Example application']);
        $user = $this->createUser();

        $response = $this->actingAs($user)->get('/oauth/authorize?'.http_build_query($this->query()));

        $response->assertOk()
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertHeader('X-Content-Type-Options', 'nosniff')
            ->assertSee('Example application')
            ->assertSee('https://client.example/callback')
            ->assertSee('openid')
            ->assertSee('profile')
            ->assertSee('email')
            ->assertSee('name="_token"', false)
            ->assertSee('name="request_id"', false)
            ->assertSee('value="approve"', false)
            ->assertSee('value="deny"', false);

        self::assertMatchesRegularExpression('/\A[0-9a-f]{64}\z/', $response->viewData('requestId'));
        self::assertSame([], $this->app->make('db')->table('oauth_provider_authorization_codes')->get()->all());
    }

    #[Test]
    public function client_controlled_text_is_escaped_on_the_consent_screen(): void
    {
        $client = $this->createClient(['name' => '<script>alert("client")</script>']);

        $this->actingAs($this->createUser())
            ->get('/oauth/authorize?'.http_build_query($this->query()))
            ->assertOk()
            ->assertDontSee('<script>alert("client")</script>', false)
            ->assertSee('&lt;script&gt;alert(&quot;client&quot;)&lt;/script&gt;', false);
    }

    #[Test]
    #[DataProvider('invalidRequests')]
    public function malformed_or_unauthorized_requests_return_generic_protocol_errors(
        array $changes,
        int $status,
        string $error,
    ): void {
        $client = $this->createClient();
        $query = array_replace($this->query(), $changes);

        foreach ($query as $key => $value) {
            if ($value === null) {
                unset($query[$key]);
            }
        }

        $response = $this->actingAs($this->createUser())->get('/oauth/authorize?'.http_build_query($query));

        $response->assertStatus($status)
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertJson(['error' => $error])
            ->assertJsonMissing(['hint' => true])
            ->assertDontSee($client->client_id)
            ->assertDontSee('SQL')
            ->assertDontSee('vendor');
    }

    /** @return iterable<string, array{array<string, mixed>, int, string}> */
    public static function invalidRequests(): iterable
    {
        yield 'unsupported response type' => [['response_type' => 'token'], 400, 'invalid_request'];
        yield 'unsupported response mode' => [['response_mode' => 'form_post'], 400, 'invalid_request'];
        yield 'non-scalar response type' => [['response_type' => ['code']], 400, 'invalid_request'];
        yield 'missing response type' => [['response_type' => null], 400, 'invalid_request'];
        yield 'unknown client' => [['client_id' => str_repeat('b', 43)], 401, 'invalid_client'];
        yield 'non-scalar client' => [['client_id' => ['client']], 400, 'invalid_request'];
        yield 'missing client' => [['client_id' => null], 400, 'invalid_request'];
        yield 'missing state' => [['state' => null], 400, 'invalid_request'];
        yield 'empty state' => [['state' => ''], 400, 'invalid_request'];
        yield 'non-scalar state' => [['state' => ['state']], 400, 'invalid_request'];
        yield 'oversized state' => [['state' => str_repeat('s', 2049)], 400, 'invalid_request'];
        yield 'invalid utf8 state' => [['state' => "\xFF"], 400, 'invalid_request'];
        yield 'missing challenge' => [['code_challenge' => null], 400, 'invalid_request'];
        yield 'plain challenge method' => [['code_challenge_method' => 'plain'], 400, 'invalid_request'];
        yield 'missing challenge method' => [['code_challenge_method' => null], 400, 'invalid_request'];
        yield 'short challenge' => [['code_challenge' => str_repeat('A', 42)], 400, 'invalid_request'];
        yield 'noncanonical challenge' => [['code_challenge' => 'A'.str_repeat('B', 42)], 400, 'invalid_request'];
        yield 'non-scalar nonce' => [['nonce' => ['nonce']], 400, 'invalid_request'];
        yield 'oversized nonce' => [['nonce' => str_repeat('n', 2049)], 400, 'invalid_request'];
        yield 'oversized whitespace nonce' => [['nonce' => ' '.str_repeat('n', 2048).' '], 400, 'invalid_request'];
        yield 'missing scope' => [['scope' => null], 400, 'invalid_scope'];
        yield 'invalid redirect URI' => [['redirect_uri' => 'https://attacker.example/callback'], 401, 'invalid_client'];
        yield 'redirect URI query mismatch' => [['redirect_uri' => 'https://client.example/callback?extra=1'], 401, 'invalid_client'];
    }

    #[Test]
    #[DataProvider('redirectMismatches')]
    public function only_an_exact_registered_redirect_uri_is_accepted(string $redirectUri): void
    {
        $this->createClient();

        $query = array_replace($this->query(), ['redirect_uri' => $redirectUri]);

        $this->actingAs($this->createUser())
            ->get('/oauth/authorize?'.http_build_query($query))
            ->assertUnauthorized()
            ->assertJson(['error' => 'invalid_client']);
    }

    /** @return iterable<string, array{string}> */
    public static function redirectMismatches(): iterable
    {
        yield 'trailing slash' => ['https://client.example/callback/'];
        yield 'different port' => ['https://client.example:444/callback'];
        yield 'case mismatch' => ['https://client.example/Callback'];
        yield 'userinfo' => ['https://attacker@client.example/callback'];
        yield 'fragment' => ['https://client.example/callback#fragment'];
    }

    #[Test]
    public function a_revoked_client_cannot_start_authorization(): void
    {
        $client = $this->createClient();
        $client->revoke();

        $this->actingAs($this->createUser())
            ->get('/oauth/authorize?'.http_build_query($this->query()))
            ->assertUnauthorized()
            ->assertJson(['error' => 'invalid_client']);
    }

    #[Test]
    public function one_unsafe_registered_redirect_disables_the_entire_client(): void
    {
        $this->createClient([
            'redirect_uris' => ['https://client.example/callback', 'http://attacker.example/callback'],
        ]);

        $this->actingAs($this->createUser())
            ->get('/oauth/authorize?'.http_build_query($this->query()))
            ->assertUnauthorized()
            ->assertJson(['error' => 'invalid_client']);
    }

    #[Test]
    public function invalid_scope_redirects_to_the_validated_uri_with_the_original_state(): void
    {
        $this->createClient();
        $state = 'client state +&=%';
        $query = array_replace($this->query(), [
            'scope' => 'openid admin',
            'state' => $state,
        ]);

        $response = $this->actingAs($this->createUser())
            ->get('/oauth/authorize?'.http_build_query($query));

        $response->assertStatus(302)
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertContent('');
        $location = $response->headers->get('Location');
        self::assertIsString($location);
        self::assertSame('https', parse_url($location, PHP_URL_SCHEME), $location);
        self::assertSame('client.example', parse_url($location, PHP_URL_HOST));
        self::assertSame('/callback', parse_url($location, PHP_URL_PATH));
        parse_str((string) parse_url($location, PHP_URL_QUERY), $parameters);
        self::assertSame('invalid_scope', $parameters['error'] ?? null);
        self::assertSame($state, $parameters['state'] ?? null);
        self::assertArrayNotHasKey('hint', $parameters);
        self::assertStringNotContainsString('admin', $location);
    }

    #[Test]
    #[DataProvider('rawStateErrorRedirects')]
    public function raw_state_is_preserved_in_validated_authorization_error_redirects(
        string $method,
        string $state,
    ): void {
        $this->createClient();
        $query = array_replace($this->query(), [
            'scope' => 'openid admin',
            'state' => $state,
        ]);

        $response = $method === 'POST'
            ? $this->actingAs($this->createUser())->postAuthorization($query)
            : $this->actingAs($this->createUser())->get('/oauth/authorize?'.http_build_query($query));

        $response->assertStatus(302)
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertContent('');
        $location = $response->headers->get('Location');
        self::assertIsString($location);
        parse_str((string) parse_url($location, PHP_URL_QUERY), $parameters);
        self::assertSame('invalid_scope', $parameters['error'] ?? null);
        self::assertSame($state, $parameters['state'] ?? null);
        self::assertArrayNotHasKey('hint', $parameters);
    }

    /** @return iterable<string, array{string, string}> */
    public static function rawStateErrorRedirects(): iterable
    {
        yield 'GET surrounding whitespace' => ['GET', " \tclient state +&=% \n"];
        yield 'POST surrounding whitespace' => ['POST', " \tclient state +&=% \n"];
        yield 'GET whitespace-only state' => ['GET', " \t\n"];
        yield 'POST whitespace-only state' => ['POST', " \t\n"];
    }

    #[Test]
    public function disallowed_scopes_fail_without_rendering_consent(): void
    {
        $this->createClient(['scopes' => ['openid']]);
        $query = array_replace($this->query(), ['scope' => 'openid email']);

        $this->actingAs($this->createUser())
            ->get('/oauth/authorize?'.http_build_query($query))
            ->assertStatus(400)
            ->assertJson(['error' => 'invalid_scope']);
    }

    #[Test]
    public function authorization_requests_can_be_posted_as_oidc_form_data(): void
    {
        $this->createClient();

        $this->actingAs($this->createUser())
            ->post('/oauth/authorize', $this->query(), [
                'Content-Type' => 'application/x-www-form-urlencoded',
                'Origin' => 'https://client.example',
            ])
            ->assertOk()
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertSee('HTTP test client')
            ->assertSee('name="request_id"', false);
    }

    #[Test]
    public function authorization_posts_accept_registered_redirect_uris_with_query_components(): void
    {
        $this->createClient(['redirect_uris' => ['https://client.example/callback?tenant=one']]);
        $query = array_replace($this->query(), [
            'redirect_uri' => 'https://client.example/callback?tenant=one',
        ]);

        $this->actingAs($this->createUser())
            ->postAuthorization($query)
            ->assertOk()
            ->assertSee('https://client.example/callback?tenant=one');
    }

    #[Test]
    #[DataProvider('authorizationTransports')]
    public function raw_state_is_preserved_through_explicit_consent(string $method): void
    {
        $this->createClient();
        $user = $this->createUser();
        $state = " \tclient state +&=% \n";
        $query = array_replace($this->query(), ['state' => $state]);

        $authorization = $method === 'POST'
            ? $this->actingAs($user)->postAuthorization($query)
            : $this->actingAs($user)->get('/oauth/authorize?'.http_build_query($query));

        $authorization->assertOk();
        $requestId = $authorization->viewData('requestId');
        self::assertIsString($requestId);

        $consent = $this->actingAs($user)->post('/oauth/consent', [
            'request_id' => $requestId,
            'decision' => 'approve',
        ]);
        $consent->assertRedirect();
        $location = $consent->headers->get('Location');
        self::assertIsString($location);
        parse_str((string) parse_url($location, PHP_URL_QUERY), $parameters);
        self::assertSame($state, $parameters['state'] ?? null);
    }

    /** @return iterable<string, array{string}> */
    public static function authorizationTransports(): iterable
    {
        yield 'GET' => ['GET'];
        yield 'POST' => ['POST'];
    }

    #[Test]
    public function authorization_posts_reject_json_query_mixing_and_untrusted_origins(): void
    {
        $this->createClient();
        $user = $this->createUser();

        $this->actingAs($user)
            ->postJson('/oauth/authorize', $this->query(), ['Origin' => 'https://client.example'])
            ->assertBadRequest()
            ->assertJson(['error' => 'invalid_request']);

        $this->actingAs($user)
            ->post('/oauth/authorize?unexpected=1', $this->query(), [
                'Content-Type' => 'application/x-www-form-urlencoded',
                'Origin' => 'https://client.example',
            ])
            ->assertBadRequest()
            ->assertJson(['error' => 'invalid_request']);

        foreach ([null, 'https://attacker.example'] as $origin) {
            $headers = ['Content-Type' => 'application/x-www-form-urlencoded'];

            if ($origin !== null) {
                $headers['Origin'] = $origin;
            }

            $this->actingAs($user)
                ->post('/oauth/authorize', $this->query(), $headers)
                ->assertBadRequest()
                ->assertJson(['error' => 'invalid_request']);
        }
    }

    #[Test]
    public function prompt_none_returns_login_required_without_rendering_authentication_ui(): void
    {
        $this->createClient();
        $query = array_replace($this->query(), ['prompt' => 'none']);

        $response = $this->get('/oauth/authorize?'.http_build_query($query));

        $this->assertAuthorizationRedirectError($response, 'login_required');
    }

    #[Test]
    public function guest_authorization_requests_resume_after_login_without_leaking_parameters(): void
    {
        $this->createClient();
        $user = $this->createUser();

        $response = $this->get('/oauth/authorize?'.http_build_query($this->query()));

        $response->assertRedirect(route('filament.app.auth.login'));
        $intended = session('url.intended');
        self::assertIsString($intended);
        parse_str((string) parse_url($intended, PHP_URL_QUERY), $parameters);
        self::assertArrayHasKey('oauth_provider_resume', $parameters);
        self::assertArrayNotHasKey('client_id', $parameters);
        self::assertArrayNotHasKey('state', $parameters);
        self::assertArrayNotHasKey('code_challenge', $parameters);

        $this->actingAs($user)
            ->get($intended)
            ->assertOk()
            ->assertSee('name="request_id"', false);
    }

    #[Test]
    public function prompt_none_returns_consent_required_when_explicit_consent_is_still_needed(): void
    {
        $this->createClient();
        $query = array_replace($this->query(), ['prompt' => 'none']);

        $response = $this->actingAs($this->createUser())
            ->get('/oauth/authorize?'.http_build_query($query));

        $this->assertAuthorizationRedirectError($response, 'consent_required');
    }

    #[Test]
    public function prompt_login_requires_confirmation_before_logging_out_the_current_device(): void
    {
        $this->createClient();
        $user = $this->createUser();
        $query = array_replace($this->query(), ['prompt' => 'login']);

        $response = $this->actingAs($user)->get('/oauth/authorize?'.http_build_query($query));

        $response->assertRedirect();
        $location = $response->headers->get('Location');
        self::assertIsString($location);
        self::assertSame('/oauth/reauthenticate', parse_url($location, PHP_URL_PATH));
        self::assertFalse(Auth::guard('web')->guest());
        parse_str((string) parse_url($location, PHP_URL_QUERY), $parameters);
        self::assertIsString($parameters['resume'] ?? null);

        $this->actingAs($user)->get($location)
            ->assertOk()
            ->assertSee('Confirm sign-in', false)
            ->assertSee('name="resume"', false);

        $this->actingAs($user)->post('/oauth/reauthenticate', [
            'resume' => $parameters['resume'] ?? null,
        ])->assertRedirect(route('filament.app.auth.login'));
        self::assertTrue(Auth::guard('web')->guest());
    }

    #[Test]
    public function reauthentication_rejects_invalid_and_expired_resume_handles_without_logging_out(): void
    {
        $this->createClient();
        $user = $this->createUser();
        Carbon::setTestNow('2026-11-29 12:00:00');

        $this->actingAs($user)->get('/oauth/reauthenticate')->assertStatus(400);
        $this->actingAs($user)->get('/oauth/reauthenticate?resume='.str_repeat('a', 64))->assertStatus(400);
        self::assertFalse(Auth::guard('web')->guest());

        $response = $this->actingAs($user)->get('/oauth/authorize?'.http_build_query(
            array_replace($this->query(), ['prompt' => 'login']),
        ));
        $response->assertRedirect();
        $location = $response->headers->get('Location');
        self::assertIsString($location);

        Carbon::setTestNow('2026-11-29 12:10:01');
        $this->actingAs($user)->get($location)->assertStatus(400);
        self::assertFalse(Auth::guard('web')->guest());
    }

    #[Test]
    public function reauthentication_confirmation_requires_a_valid_csrf_token(): void
    {
        $this->app->instance(ValidateCsrfToken::class, new TestCsrfMiddleware($this->app, $this->app->make(Encrypter::class)));
        $this->createClient();
        $user = $this->createUser();
        $response = $this->actingAs($user)->get('/oauth/authorize?'.http_build_query(
            array_replace($this->query(), ['prompt' => 'login']),
        ));
        $response->assertRedirect();
        $location = $response->headers->get('Location');
        self::assertIsString($location);
        parse_str((string) parse_url($location, PHP_URL_QUERY), $parameters);
        $resume = $parameters['resume'] ?? null;
        self::assertIsString($resume);
        $this->withSession(['_token' => 'reauth-csrf-token']);

        $this->actingAs($user)->post('/oauth/reauthenticate', [
            '_token' => 'wrong-token',
            'resume' => $resume,
        ])->assertStatus(419);
        self::assertFalse(Auth::guard('web')->guest());

        $this->actingAs($user)->post('/oauth/reauthenticate', [
            '_token' => 'reauth-csrf-token',
            'resume' => $resume,
        ])->assertRedirect(route('filament.app.auth.login'));
        self::assertTrue(Auth::guard('web')->guest());
    }

    #[Test]
    public function reauthentication_rejects_a_resume_handle_bound_to_another_user(): void
    {
        $this->createClient();
        $owner = $this->createUser();
        $otherUser = $this->createUser();
        $response = $this->actingAs($owner)->get('/oauth/authorize?'.http_build_query(
            array_replace($this->query(), ['prompt' => 'login']),
        ));
        $response->assertRedirect();
        $location = $response->headers->get('Location');
        self::assertIsString($location);

        $this->actingAs($otherUser)->get($location)->assertStatus(400);
        self::assertFalse(Auth::guard('web')->guest());
    }

    #[Test]
    public function max_age_uses_the_recorded_authentication_time_and_forces_stale_sessions_to_login(): void
    {
        $this->createClient();
        $user = $this->createUser();
        Carbon::setTestNow('2026-11-29 12:00:00');
        event(new Login('web', $user, false));
        $query = array_replace($this->query(), ['max_age' => '60']);

        Carbon::setTestNow('2026-11-29 12:00:30');
        $this->actingAs($user)
            ->get('/oauth/authorize?'.http_build_query($query))
            ->assertOk();

        Carbon::setTestNow('2026-11-29 12:02:00');
        $response = $this->actingAs($user)->get('/oauth/authorize?'.http_build_query($query));
        $response->assertRedirect();
        $location = $response->headers->get('Location');
        self::assertIsString($location);
        self::assertSame('/oauth/reauthenticate', parse_url($location, PHP_URL_PATH));
        self::assertFalse(Auth::guard('web')->guest());
    }

    #[Test]
    public function max_age_zero_requires_reauthentication_even_for_a_fresh_session(): void
    {
        $this->createClient();
        $user = $this->createUser();
        Carbon::setTestNow('2026-11-29 12:00:00');
        event(new Login('web', $user, false));
        $query = array_replace($this->query(), ['max_age' => '0']);

        $response = $this->actingAs($user)->get('/oauth/authorize?'.http_build_query($query));

        $response->assertRedirect();
        $location = $response->headers->get('Location');
        self::assertIsString($location);
        self::assertSame('/oauth/reauthenticate', parse_url($location, PHP_URL_PATH));
        self::assertFalse(Auth::guard('web')->guest());
    }

    #[Test]
    public function max_age_without_a_recorded_web_login_requires_reauthentication(): void
    {
        $this->createClient();
        $user = $this->createUser();
        $query = array_replace($this->query(), ['max_age' => '60']);

        $response = $this->actingAs($user)->get('/oauth/authorize?'.http_build_query($query));

        $response->assertRedirect();
        $location = $response->headers->get('Location');
        self::assertIsString($location);
        self::assertSame('/oauth/reauthenticate', parse_url($location, PHP_URL_PATH));
        self::assertFalse(Auth::guard('web')->guest());
    }

    #[Test]
    #[DataProvider('reauthenticationRequests')]
    public function authorization_gets_survive_reauthentication_without_replaying_the_login_requirement(
        array $changes,
    ): void {
        $this->createClient();
        $user = $this->createUser();
        Carbon::setTestNow('2026-11-29 12:00:00');
        event(new Login('web', $user, false));
        $query = array_replace($this->query(), $changes);

        $response = $this->actingAs($user)->get('/oauth/authorize?'.http_build_query($query));

        $response->assertRedirect();
        $location = $response->headers->get('Location');
        self::assertIsString($location);
        self::assertSame('/oauth/reauthenticate', parse_url($location, PHP_URL_PATH));
        self::assertFalse(Auth::guard('web')->guest());
        parse_str((string) parse_url($location, PHP_URL_QUERY), $parameters);
        $resume = $parameters['resume'] ?? null;
        self::assertIsString($resume);

        $this->actingAs($user)->post('/oauth/reauthenticate', ['resume' => $resume])
            ->assertRedirect(route('filament.app.auth.login'));
        self::assertTrue(Auth::guard('web')->guest());
        $intended = session('url.intended');
        self::assertIsString($intended);
        parse_str((string) parse_url($intended, PHP_URL_QUERY), $parameters);
        self::assertArrayHasKey('oauth_provider_resume', $parameters);
        self::assertArrayNotHasKey('client_id', $parameters);
        self::assertArrayNotHasKey('prompt', $parameters);
        self::assertArrayNotHasKey('max_age', $parameters);

        Carbon::setTestNow('2026-11-29 12:00:01');
        event(new Login('web', $user, false));
        $resumedResponse = $this->actingAs($user)->get($intended);
        self::assertSame(200, $resumedResponse->status(), $resumedResponse->headers->get('Location') ?? '');
        $resumedResponse->assertSee('name="request_id"', false);
    }

    /** @return iterable<string, array{array<string, string>}> */
    public static function reauthenticationRequests(): iterable
    {
        yield 'explicit login prompt' => [['prompt' => 'login']];
        yield 'zero maximum age' => [['max_age' => '0']];
    }

    #[Test]
    public function authorization_posts_survive_reauthentication_without_putting_form_data_in_the_login_url(): void
    {
        $this->createClient();
        $user = $this->createUser();
        Carbon::setTestNow('2026-11-29 12:00:00');
        event(new Login('web', $user, false));
        $state = " \tclient state +&=% \n";
        $query = array_replace($this->query(), ['prompt' => 'login', 'state' => $state]);

        $response = $this->actingAs($user)->postAuthorization($query);

        $response->assertRedirect();
        $location = $response->headers->get('Location');
        self::assertIsString($location);
        self::assertSame('/login', parse_url($location, PHP_URL_PATH));
        self::assertStringNotContainsString('client_id', $location);
        self::assertStringNotContainsString('code_challenge', $location);
        $intended = session('url.intended');
        self::assertIsString($intended);
        parse_str((string) parse_url($intended, PHP_URL_QUERY), $parameters);
        $resume = $parameters['oauth_provider_resume'] ?? null;
        self::assertIsString($resume);
        self::assertMatchesRegularExpression('/\A[0-9a-f]{64}\z/', $resume);
        self::assertArrayNotHasKey('client_id', $parameters);

        Carbon::setTestNow('2026-11-29 12:00:01');
        event(new Login('web', $user, false));
        $resumedResponse = $this->actingAs($user)->get($intended);
        self::assertSame(200, $resumedResponse->status(), $resumedResponse->headers->get('Location') ?? '');
        $resumedResponse
            ->assertSee('name="request_id"', false);
        $requestId = $resumedResponse->viewData('requestId');
        self::assertIsString($requestId);

        $consent = $this->actingAs($user)->post('/oauth/consent', [
            'request_id' => $requestId,
            'decision' => 'approve',
        ]);
        $consent->assertRedirect();
        $location = $consent->headers->get('Location');
        self::assertIsString($location);
        parse_str((string) parse_url($location, PHP_URL_QUERY), $parameters);
        self::assertSame($state, $parameters['state'] ?? null);
        $authorizationCode = AuthorizationCode::query()->firstOrFail();
        self::assertSame('client-nonce', $authorizationCode->nonce);
        self::assertSame(
            Carbon::parse('2026-11-29 12:00:01')->getTimestamp(),
            $authorizationCode->authenticated_at?->getTimestamp(),
        );
    }

    #[Test]
    public function a_valid_id_token_hint_for_the_same_client_and_user_is_accepted(): void
    {
        $client = $this->createClient();
        $user = $this->createUser();
        $hint = $this->app->make(JwtTokenService::class)->issueIdToken(
            $user->uuid,
            $client->client_id,
            'hint-nonce',
        );
        $query = array_replace($this->query(), ['id_token_hint' => $hint]);

        $this->actingAs($user)
            ->get('/oauth/authorize?'.http_build_query($query))
            ->assertOk();
    }

    #[Test]
    public function an_access_token_is_rejected_as_an_id_token_hint(): void
    {
        $client = $this->createClient();
        $user = $this->createUser();
        $tokens = $this->issueTokens($client, $user);
        $tokens->assertOk();
        $accessToken = $tokens->json('access_token');
        self::assertIsString($accessToken);
        $query = array_replace($this->query(), ['id_token_hint' => $accessToken]);

        $this->actingAs($user)
            ->get('/oauth/authorize?'.http_build_query($query))
            ->assertBadRequest()
            ->assertJson(['error' => 'invalid_request']);
    }

    #[Test]
    public function an_id_token_hint_for_another_client_is_rejected(): void
    {
        $client = $this->createClient();
        $user = $this->createUser();
        $hint = $this->app->make(JwtTokenService::class)->issueIdToken(
            $user->uuid,
            str_repeat('b', 43),
            'hint-nonce',
        );
        $query = array_replace($this->query(), ['id_token_hint' => $hint]);

        $this->actingAs($user)
            ->get('/oauth/authorize?'.http_build_query($query))
            ->assertBadRequest()
            ->assertJson(['error' => 'invalid_request']);
    }

    #[Test]
    public function an_id_token_hint_for_another_user_does_not_replace_the_authenticated_identity(): void
    {
        $client = $this->createClient();
        $user = $this->createUser();
        $otherUser = $this->createUser();
        $hint = $this->app->make(JwtTokenService::class)->issueIdToken(
            $otherUser->uuid,
            $client->client_id,
            'hint-nonce',
        );
        $query = array_replace($this->query(), ['id_token_hint' => $hint]);

        $this->actingAs($user)
            ->get('/oauth/authorize?'.http_build_query($query))
            ->assertBadRequest()
            ->assertJson(['error' => 'invalid_request']);
    }

    #[Test]
    #[DataProvider('unsupportedAuthenticationRequirements')]
    public function unsupported_or_malformed_oidc_parameters_are_rejected(array $parameters): void
    {
        $this->createClient();
        $query = array_replace($this->query(), $parameters);

        $this->actingAs($this->createUser())
            ->get('/oauth/authorize?'.http_build_query($query))
            ->assertStatus(400)
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertJson(['error' => 'invalid_request']);
    }

    /** @return iterable<string, array{array<string, string>}> */
    public static function unsupportedAuthenticationRequirements(): iterable
    {
        yield 'combined prompt none' => [['prompt' => 'none login']];
        yield 'unknown prompt' => [['prompt' => 'unknown']];
        yield 'unsupported account selection' => [['prompt' => 'select_account']];
        yield 'unsupported request object' => [['request' => 'signed.jwt.value']];
        yield 'unsupported request uri' => [['request_uri' => 'https://client.example/request.jwt']];
        yield 'negative max age' => [['max_age' => '-1']];
        yield 'fractional max age' => [['max_age' => '1.5']];
        yield 'non-numeric max age' => [['max_age' => 'later']];
        yield 'oversized id token hint' => [['id_token_hint' => str_repeat('a', 16_385)]];
        yield 'empty id token hint' => [['id_token_hint' => '']];
        yield 'unsupported claims parameter' => [['claims' => '{"id_token":{"auth_time":null}}']];
        yield 'malformed claims json' => [['claims' => '{not-json']];
        yield 'non-object claims json' => [['claims' => '[]']];
        yield 'malformed id token claims' => [['claims' => '{"id_token":"invalid"}']];
    }

    private function assertAuthorizationRedirectError(TestResponse $response, string $error): void
    {
        $response->assertStatus(302)->assertHeader('Cache-Control', 'no-store, private');
        $location = $response->headers->get('Location');
        self::assertIsString($location);
        self::assertSame('https', parse_url($location, PHP_URL_SCHEME), $location);
        self::assertSame('client.example', parse_url($location, PHP_URL_HOST));
        self::assertSame('/callback', parse_url($location, PHP_URL_PATH));
        parse_str((string) parse_url($location, PHP_URL_QUERY), $parameters);
        self::assertSame($error, $parameters['error'] ?? null);
        self::assertSame('client-state', $parameters['state'] ?? null);
        self::assertArrayNotHasKey('hint', $parameters);
    }

    /** @param array<string, string> $query */
    private function postAuthorization(array $query): TestResponse
    {
        return $this->call(
            'POST',
            '/oauth/authorize',
            $query,
            [],
            [],
            [
                'CONTENT_TYPE' => 'application/x-www-form-urlencoded',
                'HTTP_ORIGIN' => 'https://client.example',
            ],
            http_build_query($query, '', '&', PHP_QUERY_RFC1738),
        );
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
}
