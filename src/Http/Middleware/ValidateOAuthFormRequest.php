<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use League\OAuth2\Server\Exception\OAuthServerException;
use PanelAuth\OAuthProvider\Http\OAuthErrorResponder;
use Symfony\Component\HttpFoundation\Response;

final class ValidateOAuthFormRequest
{
    private const MAX_BODY_LENGTH = 32_768;

    public function __construct(private readonly OAuthErrorResponder $errorResponder) {}

    /** @param Closure(Request): Response $next */
    public function handle(Request $request, Closure $next): Response
    {
        $queryString = $request->getQueryString();

        if ($queryString !== null && $queryString !== '') {
            return $this->errorResponder->toLaravel(OAuthServerException::invalidRequest('query'));
        }

        $contentTypeHeader = $request->header('Content-Type');
        $contentType = is_string($contentTypeHeader)
            ? strtolower(trim(explode(';', $contentTypeHeader, 2)[0]))
            : '';

        if ($contentType !== 'application/x-www-form-urlencoded'
            || strlen($request->getContent()) > self::MAX_BODY_LENGTH) {
            return $this->errorResponder->toLaravel(OAuthServerException::invalidRequest('content_type'));
        }

        $authorization = $request->header('Authorization');

        if (is_string($authorization) && $authorization !== '') {
            if (preg_match('/\ABasic +\S+\z/i', $authorization) !== 1
                || $request->exists('client_id')
                || $request->exists('client_secret')) {
                return $this->errorResponder->toLaravel(OAuthServerException::invalidRequest('authorization'));
            }
        }

        return $next($request);
    }
}
