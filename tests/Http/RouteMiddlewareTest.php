<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Http;

use App\Http\Middleware\RequireTwoFactorAuthentication;
use Illuminate\Foundation\Http\Kernel;
use Illuminate\Foundation\Http\Middleware\VerifyCsrfToken;
use Illuminate\Support\Facades\Route;
use PanelAuth\OAuthProvider\Http\Middleware\PrepareOAuthAuthorization;
use PanelAuth\OAuthProvider\Tests\Support\FakePelicanMfaMiddleware;
use PHPUnit\Framework\Attributes\Test;

final class RouteMiddlewareTest extends HttpTestCase
{
    #[Test]
    public function authorization_and_consent_use_web_auth_mfa_and_throttling(): void
    {
        $authorization = Route::getRoutes()->getByName('oauth-provider.authorize');
        $consent = Route::getRoutes()->getByName('oauth-provider.consent');
        $reauthentication = Route::getRoutes()->getByName('oauth-provider.reauthenticate');

        self::assertNotNull($authorization);
        self::assertNotNull($consent);
        self::assertNotNull($reauthentication);
        self::assertContains('web', $authorization->gatherMiddleware());
        self::assertContains(PrepareOAuthAuthorization::class, $authorization->gatherMiddleware());
        self::assertLessThan(
            array_search('auth:web', $authorization->gatherMiddleware(), true),
            array_search(PrepareOAuthAuthorization::class, $authorization->gatherMiddleware(), true),
        );
        self::assertSame(['GET', 'POST', 'HEAD'], $authorization->methods());
        self::assertContains(VerifyCsrfToken::class, $authorization->excludedMiddleware());
        self::assertNotContains(VerifyCsrfToken::class, $consent->excludedMiddleware());
        self::assertContains('auth:web', $authorization->gatherMiddleware());
        self::assertContains(RequireTwoFactorAuthentication::class, $authorization->gatherMiddleware());
        self::assertContains('throttle:oauth-provider-authorization', $authorization->gatherMiddleware());
        self::assertNotContains('api', $authorization->gatherMiddleware());
        self::assertContains('web', $consent->gatherMiddleware());
        self::assertContains('auth:web', $consent->gatherMiddleware());
        self::assertContains(RequireTwoFactorAuthentication::class, $consent->gatherMiddleware());
        self::assertContains('throttle:oauth-provider-consent', $consent->gatherMiddleware());
        self::assertSame(['GET', 'POST', 'HEAD'], $reauthentication->methods());
        self::assertNotContains(VerifyCsrfToken::class, $reauthentication->excludedMiddleware());
        self::assertContains('web', $reauthentication->gatherMiddleware());
        self::assertContains('auth:web', $reauthentication->gatherMiddleware());
        self::assertContains(RequireTwoFactorAuthentication::class, $reauthentication->gatherMiddleware());
        self::assertContains('throttle:oauth-provider-authorization', $reauthentication->gatherMiddleware());
        self::assertTrue(collect($this->app->make(Kernel::class)->getMiddlewareGroups()['web'])->contains(
            static fn (string $middleware): bool => is_a($middleware, VerifyCsrfToken::class, true),
        ));
        self::assertStringNotContainsString('auth.', $consent->getName());
    }

    #[Test]
    public function protocol_endpoints_bypass_the_authenticated_api_group(): void
    {
        foreach (['oauth-provider.token', 'oauth-provider.revoke', 'oauth-provider.userinfo'] as $name) {
            $route = Route::getRoutes()->getByName($name);

            self::assertNotNull($route);
            self::assertNotContains('api', $route->gatherMiddleware());
            self::assertNotContains('auth:sanctum', $route->gatherMiddleware());
            self::assertNotEmpty(array_filter(
                $route->gatherMiddleware(),
                static fn (string $middleware): bool => str_starts_with($middleware, 'throttle:oauth-provider-'),
            ));
        }
    }

    #[Test]
    public function guests_are_redirected_to_the_pelican_login_route(): void
    {
        $this->createClient();

        $this->get($this->authorizationUrl())
            ->assertRedirect(route('filament.app.auth.login'));
    }

    #[Test]
    public function authenticated_users_are_blocked_when_pelican_mfa_requires_them(): void
    {
        FakePelicanMfaMiddleware::$enabled = true;
        $this->createClient();

        $this->actingAs($this->createUser())
            ->get($this->authorizationUrl())
            ->assertRedirect(route('test.mfa-required'));
    }

    #[Test]
    public function disabled_provider_routes_return_not_found_without_registering_new_endpoints(): void
    {
        config(['oauth-provider.enabled' => false]);

        self::assertNotNull(Route::getRoutes()->getByName('oauth-provider.discovery'));

        $this->getJson('/.well-known/openid-configuration')->assertNotFound();
        $this->getJson('/oauth/jwks')->assertNotFound();
        $this->postJson('/oauth/token')->assertNotFound();
    }
}
