<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Http;

use Illuminate\Support\Facades\Route;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;

final class DisabledProviderBootTest extends HttpTestCase
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set([
            'oauth-provider.enabled' => false,
            'oauth-provider.issuer' => 'not-an-issuer',
        ]);
    }

    #[Test]
    public function disabled_provider_boots_with_a_malformed_issuer_and_keeps_routes_guarded(): void
    {
        $discovery = Route::getRoutes()->getByName('oauth-provider.discovery');

        self::assertNotNull($discovery);
        self::assertSame('.well-known/openid-configuration', $discovery->uri());

        $this->getJson('/.well-known/openid-configuration')
            ->assertNotFound()
            ->assertHeader('X-Content-Type-Options', 'nosniff')
            ->assertHeader('Content-Security-Policy', "default-src 'none'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
        $this->getJson('/oauth/jwks')->assertNotFound();
        $this->postJson('/oauth/token')->assertNotFound();
    }

    #[Test]
    #[DataProvider('sensitiveEndpoints')]
    public function disabled_sensitive_endpoints_are_not_cacheable(string $method, string $uri): void
    {
        $this->json($method, $uri)
            ->assertNotFound()
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertHeader('Pragma', 'no-cache')
            ->assertHeader('Expires', '0');
    }

    /** @return array<string, array{string, string}> */
    public static function sensitiveEndpoints(): array
    {
        return [
            'authorization' => ['GET', '/oauth/authorize'],
            'consent' => ['POST', '/oauth/consent'],
            'token' => ['POST', '/oauth/token'],
            'revocation' => ['POST', '/oauth/revoke'],
            'UserInfo GET' => ['GET', '/oauth/userinfo'],
            'UserInfo POST' => ['POST', '/oauth/userinfo'],
        ];
    }
}
