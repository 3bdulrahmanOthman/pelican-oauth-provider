<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Http;

use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\RateLimiter as RateLimiterFacade;
use PHPUnit\Framework\Attributes\Test;

final class RateLimitEndpointTest extends HttpTestCase
{
    #[Test]
    public function guest_authorization_requests_are_throttled_before_session_authentication(): void
    {
        RateLimiterFacade::for(
            'oauth-provider-authorization-ip',
            static fn (Request $request): Limit => Limit::perMinute(1)->by($request->ip()),
        );
        $this->createClient();
        $url = $this->authorizationUrl();

        $this->get($url)->assertRedirect(route('filament.app.auth.login'));

        $this->get($url)
            ->assertStatus(429)
            ->assertHeader('Cache-Control', 'no-store, private');

        self::assertFalse($this->app->make('request')->hasSession());
    }

    #[Test]
    public function arbitrary_invalid_token_client_ids_share_one_throttle_bucket(): void
    {
        for ($attempt = 0; $attempt < 20; $attempt++) {
            $this->post('/oauth/token', [
                'grant_type' => 'password',
                'client_id' => 'invalid-client-'.$attempt,
            ])->assertStatus(400);
        }

        $this->post('/oauth/token', [
            'grant_type' => 'password',
            'client_id' => 'invalid-client-20',
        ])->assertStatus(429);
    }

    #[Test]
    public function arbitrary_invalid_revocation_client_ids_share_one_throttle_bucket(): void
    {
        for ($attempt = 0; $attempt < 30; $attempt++) {
            $this->post('/oauth/revoke', [
                'client_id' => 'invalid-client-'.$attempt,
                'token' => 'invalid-token',
            ])->assertUnauthorized();
        }

        $this->post('/oauth/revoke', [
            'client_id' => 'invalid-client-30',
            'token' => 'invalid-token',
        ])->assertStatus(429);
    }

    #[Test]
    public function registered_body_clients_behind_one_ip_have_separate_throttle_buckets(): void
    {
        $first = $this->createClient(['client_id' => str_repeat('a', 43)]);
        $second = $this->createClient(['client_id' => str_repeat('b', 43)]);

        for ($attempt = 0; $attempt < 20; $attempt++) {
            $this->post('/oauth/token', [
                'grant_type' => 'password',
                'client_id' => $first->client_id,
            ])->assertStatus(400);
        }

        $this->post('/oauth/token', [
            'grant_type' => 'password',
            'client_id' => $second->client_id,
        ])->assertStatus(400);

        $this->post('/oauth/token', [
            'grant_type' => 'password',
            'client_id' => $first->client_id,
        ])->assertStatus(429);
    }

    #[Test]
    public function registered_basic_clients_behind_one_ip_have_separate_throttle_buckets(): void
    {
        $secret = str_repeat('s', 43);
        $first = $this->createClient(['client_id' => str_repeat('c', 43)]);
        $second = $this->createClient(['client_id' => str_repeat('d', 43)]);
        $firstHeader = ['Authorization' => 'Basic '.base64_encode($first->client_id.':'.$secret)];
        $secondHeader = ['Authorization' => 'Basic '.base64_encode($second->client_id.':'.$secret)];

        for ($attempt = 0; $attempt < 20; $attempt++) {
            $this->post('/oauth/token', ['grant_type' => 'password'], $firstHeader)->assertStatus(400);
        }

        $this->post('/oauth/token', ['grant_type' => 'password'], $secondHeader)->assertStatus(400);

        $this->post('/oauth/token', ['grant_type' => 'password'], $firstHeader)->assertStatus(429);
    }
}
