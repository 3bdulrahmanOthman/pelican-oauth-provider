<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Http;

use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Contracts\Encryption\Encrypter;
use Illuminate\Foundation\Http\Middleware\ValidateCsrfToken;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Testing\TestResponse;
use PanelAuth\OAuthProvider\Http\Controllers\TokenController;
use PanelAuth\OAuthProvider\Tests\Support\TestCsrfMiddleware;
use PHPUnit\Framework\Attributes\Test;
use RuntimeException;

final class ExceptionResponseTest extends HttpTestCase
{
    #[Test]
    public function guest_authentication_redirects_keep_sensitive_response_headers(): void
    {
        $this->createClient();

        $response = $this->get($this->authorizationUrl());

        $response->assertRedirect(route('filament.app.auth.login'));
        $this->assertSensitiveHeaders($response);
    }

    #[Test]
    public function csrf_failures_keep_sensitive_response_headers(): void
    {
        $this->app->instance(
            ValidateCsrfToken::class,
            new TestCsrfMiddleware($this->app, $this->app->make(Encrypter::class)),
        );

        $this->actingAs($this->createUser())
            ->post('/oauth/consent', [
                'request_id' => str_repeat('a', 64),
                'decision' => 'approve',
            ])
            ->assertStatus(419)
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertHeader('Content-Security-Policy', "default-src 'none'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
    }

    #[Test]
    public function throttle_failures_keep_sensitive_response_headers(): void
    {
        RateLimiter::for('oauth-provider-token', static fn (): Limit => Limit::perMinute(1)->by('exception-test'));

        $this->post('/oauth/token', ['grant_type' => 'password'])->assertStatus(400);
        $this->post('/oauth/token', ['grant_type' => 'password'])
            ->assertStatus(429)
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertHeader('Content-Security-Policy', "default-src 'none'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
    }

    #[Test]
    public function unexpected_controller_failures_are_generic_and_keep_sensitive_response_headers(): void
    {
        $this->withExceptionHandling();

        $this->app->bind(TokenController::class, static fn (): object => new class
        {
            public function __invoke(): never
            {
                throw new RuntimeException('sensitive database detail');
            }
        });

        $this->post('/oauth/token', ['grant_type' => 'authorization_code'])
            ->assertStatus(500)
            ->assertJson(['error' => 'server_error'])
            ->assertDontSee('sensitive database detail')
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertHeader('Content-Security-Policy', "default-src 'none'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
    }

    #[Test]
    public function disabled_route_responses_keep_plugin_security_headers(): void
    {
        config(['oauth-provider.enabled' => false]);

        $this->getJson('/oauth/jwks')
            ->assertNotFound()
            ->assertHeader('X-Content-Type-Options', 'nosniff')
            ->assertHeader('Content-Security-Policy', "default-src 'none'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
    }

    private function assertSensitiveHeaders(TestResponse $response): void
    {
        $response->assertHeader('Cache-Control', 'no-store, private')
            ->assertHeader('X-Content-Type-Options', 'nosniff')
            ->assertHeader('Content-Security-Policy', "default-src 'none'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
    }
}
