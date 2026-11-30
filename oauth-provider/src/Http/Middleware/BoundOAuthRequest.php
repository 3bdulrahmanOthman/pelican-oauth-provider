<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use League\OAuth2\Server\Exception\OAuthServerException;
use PanelAuth\OAuthProvider\Http\OAuthErrorResponder;
use Symfony\Component\HttpFoundation\Response;

final class BoundOAuthRequest
{
    private const MAX_QUERY_LENGTH = 65_536;

    private const MAX_BODY_LENGTH = 32_768;

    private const MAX_PARAMETERS = 32;

    public function __construct(private readonly OAuthErrorResponder $errorResponder) {}

    /** @param Closure(Request): Response $next */
    public function handle(Request $request, Closure $next, string $bodyPolicy = 'bounded'): Response
    {
        $queryString = $request->server->get('QUERY_STRING', '');

        if (! is_string($queryString)
            || strlen($queryString) > self::MAX_QUERY_LENGTH
            || $this->parameterCount($queryString) > self::MAX_PARAMETERS) {
            return $this->invalidRequest();
        }

        $contentLength = $request->headers->get('Content-Length');

        if ($contentLength !== null
            && (preg_match('/\A[0-9]+\z/D', $contentLength) !== 1
                || (int) $contentLength > self::MAX_BODY_LENGTH
                || ($bodyPolicy === 'empty' && (int) $contentLength > 0))) {
            return $this->invalidRequest();
        }

        $body = $request->getContent();

        if (strlen($body) > self::MAX_BODY_LENGTH
            || ($bodyPolicy === 'empty' && ($body !== '' || $request->request->count() > 0 || $request->files->count() > 0))) {
            return $this->invalidRequest();
        }

        $contentType = strtolower(trim(explode(';', (string) $request->headers->get('Content-Type', ''), 2)[0]));
        $bodyParameters = $contentType === 'application/x-www-form-urlencoded'
            ? max($this->parameterCount($body), $request->request->count())
            : 0;

        if ($this->parameterCount($queryString) + $bodyParameters > self::MAX_PARAMETERS) {
            return $this->invalidRequest();
        }

        return $next($request);
    }

    private function parameterCount(string $encoded): int
    {
        return $encoded === '' ? 0 : substr_count($encoded, '&') + 1;
    }

    private function invalidRequest(): Response
    {
        $response = $this->errorResponder->toLaravel(OAuthServerException::invalidRequest('request_bounds'));
        $response->headers->set('Cache-Control', 'no-store, private');

        return $response;
    }
}
