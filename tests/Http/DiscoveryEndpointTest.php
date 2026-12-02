<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Http;

use Illuminate\Http\JsonResponse;
use PanelAuth\OAuthProvider\Http\Controllers\DiscoveryController;
use PanelAuth\OAuthProvider\Http\Controllers\JwksController;
use PanelAuth\OAuthProvider\Services\JwtKeyService;
use PHPUnit\Framework\Attributes\Test;
use RuntimeException;

final class DiscoveryEndpointTest extends HttpTestCase
{
    #[Test]
    public function discovery_advertises_only_the_supported_protocol_surface(): void
    {
        $response = $this->getJson('/.well-known/openid-configuration');

        $response->assertOk()
            ->assertHeader('Content-Type', 'application/json')
            ->assertHeader('Cache-Control', 'max-age=300, public')
            ->assertHeader('X-Content-Type-Options', 'nosniff')
            ->assertHeader('X-Frame-Options', 'DENY')
            ->assertHeader('Referrer-Policy', 'no-referrer')
            ->assertJson([
                'issuer' => 'https://panel.example',
                'authorization_endpoint' => 'https://panel.example/oauth/authorize',
                'token_endpoint' => 'https://panel.example/oauth/token',
                'jwks_uri' => 'https://panel.example/oauth/jwks',
                'revocation_endpoint' => 'https://panel.example/oauth/revoke',
                'userinfo_endpoint' => 'https://panel.example/oauth/userinfo',
                'response_types_supported' => ['code'],
                'subject_types_supported' => ['public'],
                'id_token_signing_alg_values_supported' => ['RS256'],
                'scopes_supported' => ['openid', 'profile', 'email'],
                'response_modes_supported' => ['query'],
                'grant_types_supported' => ['authorization_code', 'refresh_token'],
                'token_endpoint_auth_methods_supported' => ['none', 'client_secret_basic', 'client_secret_post'],
                'revocation_endpoint_auth_methods_supported' => ['none', 'client_secret_basic', 'client_secret_post'],
                'claims_supported' => ['sub', 'preferred_username', 'locale', 'zoneinfo', 'email'],
                'claims_parameter_supported' => false,
                'request_parameter_supported' => false,
                'request_uri_parameter_supported' => false,
            ]);
    }

    #[Test]
    public function jwks_exposes_only_public_rsa_parameters(): void
    {
        $response = $this->getJson('/oauth/jwks');

        $response->assertOk()
            ->assertHeader('Content-Type', 'application/json')
            ->assertHeader('Cache-Control', 'no-cache, public')
            ->assertJsonStructure(['keys' => [['kty', 'kid', 'use', 'alg', 'n', 'e']]])
            ->assertJsonMissing(['d', 'p', 'q', 'dp', 'dq', 'qi']);

        $keys = $response->json('keys');
        self::assertCount(1, $keys);
        self::assertSame('RSA', $keys[0]['kty']);
        self::assertSame('sig', $keys[0]['use']);
        self::assertSame('RS256', $keys[0]['alg']);
    }

    #[Test]
    public function jwks_revalidation_exposes_a_new_active_key_immediately_after_rotation(): void
    {
        $initial = $this->getJson('/oauth/jwks')->assertOk();
        $initialKid = $initial->json('keys.0.kid');
        self::assertIsString($initialKid);
        $etag = $initial->headers->get('ETag');
        self::assertIsString($etag);

        $this->getJson('/oauth/jwks', ['If-None-Match' => $etag])
            ->assertStatus(304)
            ->assertHeader('Cache-Control', 'no-cache, public');

        $rotatedKid = $this->app->make(JwtKeyService::class)->rotate();
        self::assertNotSame($initialKid, $rotatedKid);

        $this->getJson('/oauth/jwks', ['If-None-Match' => $etag])
            ->assertOk()
            ->assertHeader('Cache-Control', 'no-cache, public');

        $keys = collect($this->getJson('/oauth/jwks')->assertOk()->json('keys'))
            ->pluck('kid')
            ->all();
        self::assertContains($rotatedKid, $keys);
    }

    #[Test]
    public function jwks_error_responses_are_not_publicly_cacheable(): void
    {
        $this->withExceptionHandling();
        $this->app->bind(JwksController::class, static fn (): object => new class
        {
            public function __invoke(): JsonResponse
            {
                throw new RuntimeException('sensitive key detail');
            }
        });

        $this->getJson('/oauth/jwks')
            ->assertStatus(500)
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertDontSee('sensitive key detail');
    }

    #[Test]
    public function discovery_error_responses_are_not_publicly_cacheable(): void
    {
        $this->withExceptionHandling();
        $this->app->bind(DiscoveryController::class, static fn (): object => new class
        {
            public function __invoke(): JsonResponse
            {
                throw new RuntimeException('sensitive metadata detail');
            }
        });

        $this->getJson('/.well-known/openid-configuration')
            ->assertStatus(500)
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertDontSee('sensitive metadata detail');
    }

    #[Test]
    public function issuer_paths_are_used_consistently_for_discovery_and_endpoints(): void
    {
        $this->issuer = 'https://panel.example/identity';
        $this->refreshApplication();

        $this->getJson('/identity/.well-known/openid-configuration')
            ->assertOk()
            ->assertJson([
                'issuer' => 'https://panel.example/identity',
                'authorization_endpoint' => 'https://panel.example/identity/oauth/authorize',
                'token_endpoint' => 'https://panel.example/identity/oauth/token',
                'jwks_uri' => 'https://panel.example/identity/oauth/jwks',
                'revocation_endpoint' => 'https://panel.example/identity/oauth/revoke',
                'userinfo_endpoint' => 'https://panel.example/identity/oauth/userinfo',
            ]);
    }
}
