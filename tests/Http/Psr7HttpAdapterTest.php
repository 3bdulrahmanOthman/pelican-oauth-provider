<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Http;

use Illuminate\Http\Request;
use Nyholm\Psr7\Response;
use PanelAuth\OAuthProvider\Http\Psr7HttpAdapter;
use PHPUnit\Framework\Attributes\Test;

final class Psr7HttpAdapterTest extends HttpTestCase
{
    #[Test]
    public function it_preserves_the_http_request_data_needed_by_league(): void
    {
        $request = Request::create(
            'https://panel.example/oauth/token?extra=query',
            'POST',
            ['client_id' => 'client-identifier'],
            [],
            [],
            [
                'HTTP_AUTHORIZATION' => 'Basic dXNlcjpwYXNz',
                'HTTP_X_CUSTOM_HEADER' => 'custom-value',
                'HTTPS' => 'on',
                'SERVER_PORT' => '443',
                'SERVER_PROTOCOL' => 'HTTP/1.1',
            ],
            'raw=body',
        );
        $request->cookies->set('oauth_session', 'cookie-value');

        $psrRequest = $this->app->make(Psr7HttpAdapter::class)->fromLaravel($request);

        self::assertSame('POST', $psrRequest->getMethod());
        self::assertSame('1.1', $psrRequest->getProtocolVersion());
        self::assertSame('https://panel.example/oauth/token?extra=query', (string) $psrRequest->getUri());
        self::assertSame(['extra' => 'query'], $psrRequest->getQueryParams());
        self::assertSame(['client_id' => 'client-identifier'], $psrRequest->getParsedBody());
        self::assertSame(['oauth_session' => 'cookie-value'], $psrRequest->getCookieParams());
        self::assertSame('Basic dXNlcjpwYXNz', $psrRequest->getHeaderLine('Authorization'));
        self::assertSame('custom-value', $psrRequest->getHeaderLine('X-Custom-Header'));
        self::assertSame('on', $psrRequest->getServerParams()['HTTPS']);
        self::assertSame('raw=body', (string) $psrRequest->getBody());
    }

    #[Test]
    public function it_converts_psr_responses_without_losing_status_headers_or_body(): void
    {
        $response = (new Response(418, ['Content-Type' => 'application/json', 'X-Custom' => 'value'], '{"error":"invalid_request"}'))
            ->withAddedHeader('X-Custom', 'second-value');

        $laravelResponse = $this->app->make(Psr7HttpAdapter::class)->toLaravel($response);

        self::assertSame(418, $laravelResponse->getStatusCode());
        self::assertSame('application/json', $laravelResponse->headers->get('Content-Type'));
        self::assertSame(['value', 'second-value'], $laravelResponse->headers->all('X-Custom'));
        self::assertSame('{"error":"invalid_request"}', $laravelResponse->getContent());
    }
}
