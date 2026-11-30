<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Http;

use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\RateLimiter;
use PHPUnit\Framework\Attributes\Test;

final class RequestBoundsTest extends HttpTestCase
{
    private const MAX_QUERY_LENGTH = 65_536;

    private const MAX_BODY_LENGTH = 32_768;

    private const MAX_PARAMETERS = 32;

    #[Test]
    public function oversized_raw_queries_are_rejected_before_metadata_throttling(): void
    {
        $throttleCalls = 0;
        RateLimiter::for('oauth-provider-metadata', function (Request $request) use (&$throttleCalls): Limit {
            $throttleCalls++;

            return Limit::perMinute(10)->by('metadata-bounds');
        });

        $this->get('/.well-known/openid-configuration?padding='.str_repeat('q', self::MAX_QUERY_LENGTH))
            ->assertBadRequest()
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertJson(['error' => 'invalid_request']);
        self::assertSame(0, $throttleCalls);

        $this->get('/.well-known/openid-configuration')->assertOk();
        self::assertSame(1, $throttleCalls);
    }

    #[Test]
    public function oversized_raw_bodies_are_rejected_before_token_throttling(): void
    {
        $throttleCalls = 0;
        RateLimiter::for('oauth-provider-token-ip', function (Request $request) use (&$throttleCalls): Limit {
            $throttleCalls++;

            return Limit::perMinute(10)->by('token-body-bounds');
        });
        $body = 'grant_type=password&padding='.str_repeat('b', self::MAX_BODY_LENGTH);

        $this->call('POST', '/oauth/token', [], [], [], [
            'CONTENT_TYPE' => 'application/x-www-form-urlencoded',
        ], $body)
            ->assertBadRequest()
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertJson(['error' => 'invalid_request']);
        self::assertSame(0, $throttleCalls);

        $this->post('/oauth/token', ['grant_type' => 'password'])->assertBadRequest();
        self::assertSame(1, $throttleCalls);
    }

    #[Test]
    public function oversized_content_lengths_are_rejected_before_token_throttling(): void
    {
        $throttleCalls = 0;
        RateLimiter::for('oauth-provider-token-ip', function (Request $request) use (&$throttleCalls): Limit {
            $throttleCalls++;

            return Limit::perMinute(10)->by('token-length-bounds');
        });

        $this->call('POST', '/oauth/token', [], [], [], [
            'CONTENT_TYPE' => 'application/x-www-form-urlencoded',
            'CONTENT_LENGTH' => (string) (self::MAX_BODY_LENGTH + 1),
        ], 'grant_type=password')
            ->assertBadRequest()
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertJson(['error' => 'invalid_request']);
        self::assertSame(0, $throttleCalls);

        $this->post('/oauth/token', ['grant_type' => 'password'])->assertBadRequest();
        self::assertSame(1, $throttleCalls);
    }

    #[Test]
    public function excessive_form_parameters_are_rejected_before_token_throttling(): void
    {
        $throttleCalls = 0;
        RateLimiter::for('oauth-provider-token-ip', function (Request $request) use (&$throttleCalls): Limit {
            $throttleCalls++;

            return Limit::perMinute(10)->by('token-parameter-bounds');
        });
        $parameters = ['grant_type' => 'password'];

        for ($index = 0; $index < self::MAX_PARAMETERS; $index++) {
            $parameters['extra_'.$index] = 'x';
        }

        $this->post('/oauth/token', $parameters)
            ->assertBadRequest()
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertJson(['error' => 'invalid_request']);
        self::assertSame(0, $throttleCalls);

        $this->post('/oauth/token', ['grant_type' => 'password'])->assertBadRequest();
        self::assertSame(1, $throttleCalls);
    }

    #[Test]
    public function excessive_query_parameters_are_rejected_before_metadata_throttling(): void
    {
        $throttleCalls = 0;
        RateLimiter::for('oauth-provider-metadata', function (Request $request) use (&$throttleCalls): Limit {
            $throttleCalls++;

            return Limit::perMinute(10)->by('metadata-parameter-bounds');
        });
        $parameters = [];

        for ($index = 0; $index <= self::MAX_PARAMETERS; $index++) {
            $parameters['parameter_'.$index] = 'x';
        }

        $this->get('/.well-known/openid-configuration?'.http_build_query($parameters))
            ->assertBadRequest()
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertJson(['error' => 'invalid_request']);
        self::assertSame(0, $throttleCalls);

        $this->get('/.well-known/openid-configuration')->assertOk();
        self::assertSame(1, $throttleCalls);
    }
}
