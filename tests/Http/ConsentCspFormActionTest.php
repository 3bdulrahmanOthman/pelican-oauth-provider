<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Http;

use PHPUnit\Framework\Attributes\Test;

/**
 * Regression for a browser-proven defect: Chrome enforces `form-action`
 * across the whole redirect chain of a form submission, so a static
 * `form-action 'self'` on the consent document silently blocks the
 * post-consent redirect to the client's registered redirect URI.
 * The consent response must allow exactly the validated redirect origin.
 */
final class ConsentCspFormActionTest extends HttpTestCase
{
    private const BASE_CSP = "default-src 'none'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

    #[Test]
    public function consent_page_csp_allows_the_registered_redirect_origin(): void
    {
        $this->createClient();

        $response = $this->actingAs($this->createUser())->get($this->authorizationUrl());

        $response->assertOk()
            ->assertHeader('Content-Security-Policy', self::BASE_CSP.' https://client.example');
    }

    #[Test]
    public function loopback_redirect_origin_is_allowed_when_loopback_is_enabled(): void
    {
        config(['oauth-provider.allow_loopback_http' => true]);
        $this->createClient(['redirect_uris' => ['http://localhost:9999/callback']]);

        $response = $this->actingAs($this->createUser())->get(
            $this->authorizationUrl(['redirect_uri' => 'http://localhost:9999/callback']),
        );

        $response->assertOk()
            ->assertHeader('Content-Security-Policy', self::BASE_CSP.' http://localhost:9999');
    }

    #[Test]
    public function non_default_port_redirect_origin_is_preserved(): void
    {
        $this->createClient(['redirect_uris' => ['https://client.example:8443/callback']]);

        $response = $this->actingAs($this->createUser())->get(
            $this->authorizationUrl(['redirect_uri' => 'https://client.example:8443/callback']),
        );

        $response->assertOk()
            ->assertHeader('Content-Security-Policy', self::BASE_CSP.' https://client.example:8443');
    }

    #[Test]
    public function csp_allows_only_self_and_the_validated_redirect_origin(): void
    {
        $this->createClient();

        $response = $this->actingAs($this->createUser())->get($this->authorizationUrl());

        $csp = (string) $response->headers->get('Content-Security-Policy');
        self::assertStringContainsString("form-action 'self' https://client.example", $csp);
        self::assertStringNotContainsString('evil.example', $csp);
        self::assertSame(
            "default-src 'none'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self' https://client.example",
            $csp,
        );
    }

    #[Test]
    public function responses_without_a_validated_authorization_keep_form_action_self_only(): void
    {
        $response = $this->post('/oauth/token', []);

        $response->assertHeader('Content-Security-Policy', self::BASE_CSP);
    }

    #[Test]
    public function host_characters_that_could_terminate_the_directive_fall_back_to_self_only(): void
    {
        // parse_url accepts these characters in a host and registration does
        // not reject them, so the middleware must never interpolate an
        // unvetted host into the CSP header.
        $this->createClient(['redirect_uris' => ['https://a;b.example/callback']]);

        $response = $this->actingAs($this->createUser())->get(
            $this->authorizationUrl(['redirect_uri' => 'https://a;b.example/callback']),
        );

        $response->assertOk()
            ->assertHeader('Content-Security-Policy', self::BASE_CSP);
    }

    #[Test]
    public function ipv6_redirect_origin_is_emitted_in_bracketed_form(): void
    {
        $this->createClient(['redirect_uris' => ['https://[::1]:8443/callback']]);

        $response = $this->actingAs($this->createUser())->get(
            $this->authorizationUrl(['redirect_uri' => 'https://[::1]:8443/callback']),
        );

        $response->assertOk()
            ->assertHeader('Content-Security-Policy', self::BASE_CSP.' https://[::1]:8443');
    }

    #[Test]
    public function uppercase_host_is_lowercased_in_the_emitted_origin(): void
    {
        $this->createClient(['redirect_uris' => ['https://UPPER.Example/callback']]);

        $response = $this->actingAs($this->createUser())->get(
            $this->authorizationUrl(['redirect_uri' => 'https://UPPER.Example/callback']),
        );

        $response->assertOk()
            ->assertHeader('Content-Security-Policy', self::BASE_CSP.' https://upper.example');
    }
}
