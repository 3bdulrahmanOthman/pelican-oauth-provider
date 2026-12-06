<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Http;

use Illuminate\Support\Facades\Route;
use PHPUnit\Framework\Attributes\Test;

/**
 * The consent and reauthentication screens are standalone, server-rendered
 * Blade documents outside Pelican's Filament/Tailwind build, and they are
 * served under `default-src 'none'` plus `style-src 'self'`. Styling therefore
 * must come from exactly one same-origin plugin stylesheet: no inline
 * `<style>` blocks, no inline `script`, and no external stylesheet host.
 */
final class ConsentPageMarkupTest extends HttpTestCase
{
    private const STYLESHEET_PATH = '/oauth/assets/consent.css';

    #[Test]
    public function the_consent_page_links_the_plugin_stylesheet(): void
    {
        $this->createClient();

        $response = $this->actingAs($this->createUser())->get($this->authorizationUrl());
        $response->assertOk();
        $html = (string) $response->getContent();

        $this->assertStylesheetIsLinked($html);
        self::assertStringContainsString('class="oauth-consent"', $html);
        self::assertStringContainsString('data-oauth-form', $html);

        // The design must stay dependency-free and CSP-clean.
        self::assertStringNotContainsString('<style', $html);
        self::assertStringNotContainsString('<script', $html);
        self::assertStringNotContainsString('http://cdn', $html);
        self::assertStringNotContainsString('https://cdn', $html);
    }

    #[Test]
    public function the_reauthenticate_page_uses_the_same_plugin_stylesheet(): void
    {
        $this->createClient();
        $user = $this->createUser();

        $response = $this->actingAs($user)->get($this->authorizationUrl(['prompt' => 'login']));
        $response->assertRedirect();

        $location = (string) $response->headers->get('Location');
        self::assertSame('/oauth/reauthenticate', parse_url($location, PHP_URL_PATH));
        $page = $this->actingAs($user)->get($location);
        $page->assertOk();

        $html = (string) $page->getContent();
        $this->assertStylesheetIsLinked($html);
        self::assertStringContainsString('class="oauth-consent"', $html);
        self::assertStringContainsString('Confirm sign-in', $html);
        self::assertStringContainsString('name="resume"', $html);
        self::assertStringNotContainsString('<style', $html);
        self::assertStringNotContainsString('<script', $html);
    }

    #[Test]
    public function the_consent_page_follows_the_accessible_form_structure(): void
    {
        $this->createClient();

        $html = (string) $this->actingAs($this->createUser())
            ->get($this->authorizationUrl())
            ->assertOk()
            ->getContent();

        // Decorative app mark must not be announced twice with the heading.
        self::assertStringContainsString('aria-hidden="true"', $html);
        // Each semantic region is a labelled landmark rather than a bare block.
        self::assertStringContainsString('aria-labelledby="oauth-details-title"', $html);
        self::assertStringContainsString('aria-labelledby="oauth-scopes-title"', $html);
        // Buttons are explicit submits with a decision value.
        self::assertStringContainsString('type="submit"', $html);
        self::assertStringContainsString('name="decision"', $html);
        // Language is declared for screen readers.
        self::assertStringContainsString('<html lang="en"', $html);
    }

    #[Test]
    public function the_stylesheet_route_serves_css_from_the_plugin(): void
    {
        $response = $this->get(self::STYLESHEET_PATH);

        $response->assertOk()
            ->assertHeader('Content-Type');

        self::assertStringStartsWith('text/css', (string) $response->headers->get('Content-Type'));
        self::assertStringContainsString('nosniff', (string) $response->headers->get('X-Content-Type-Options'));

        $css = (string) $response->getContent();
        self::assertStringContainsString('.oauth-consent', $css);
        self::assertStringContainsString('color-scheme', $css);
        self::assertStringContainsString('prefers-color-scheme', $css);
        self::assertStringContainsString(':focus-visible', $css);
    }

    #[Test]
    public function the_stylesheet_route_is_guarded_by_provider_state(): void
    {
        config(['oauth-provider.enabled' => false]);

        $this->get(self::STYLESHEET_PATH)->assertNotFound();
    }

    #[Test]
    public function the_stylesheet_route_is_publicly_cacheable(): void
    {
        $response = $this->get(self::STYLESHEET_PATH);
        $response->assertOk();

        self::assertStringNotContainsString('no-store', (string) $response->headers->get('Cache-Control'));
        self::assertNotNull(Route::getRoutes()->getByName('oauth-provider.assets.consent'));
    }

    private function assertStylesheetIsLinked(string $html): void
    {
        self::assertMatchesRegularExpression(
            '#<link rel="stylesheet" href="https?://[^"]*/oauth/assets/consent\.css">#',
            $html,
        );
    }
}
