<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Http;

use InvalidArgumentException;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\RequestTypes\AuthorizationRequestInterface;
use LogicException;
use Symfony\Component\HttpFoundation\Response as HttpResponse;

final class OAuthErrorResponder
{
    private const DESCRIPTIONS = [
        'invalid_request' => 'The request is malformed or missing required parameters.',
        'invalid_client' => 'Client authentication failed.',
        'invalid_scope' => 'The requested scope is invalid.',
        'invalid_grant' => 'The authorization grant is invalid, expired, or revoked.',
        'unauthorized_client' => 'The client is not authorized to use this grant.',
        'unsupported_grant_type' => 'The authorization grant type is not supported.',
        'access_denied' => 'The authorization request was denied.',
        'login_required' => 'The authorization server requires the user to log in.',
        'consent_required' => 'The authorization server requires user consent.',
        'server_error' => 'The authorization server could not process the request.',
    ];

    public function toLaravel(OAuthServerException $exception): HttpResponse
    {
        $error = $exception->getErrorType();

        if (! isset(self::DESCRIPTIONS[$error])) {
            $error = 'server_error';
        }

        if ($exception->hasRedirect() && ($redirectUri = $exception->getRedirectUri()) !== null) {
            $separator = str_contains($redirectUri, '?') ? '&' : '?';
            $location = $redirectUri.$separator.http_build_query(['error' => $error], '', '&', PHP_QUERY_RFC3986);

            return response('', 302, ['Location' => $location]);
        }

        $status = $error === 'server_error' ? 500 : $exception->getHttpStatusCode();
        $response = response()->json([
            'error' => $error,
            'error_description' => self::DESCRIPTIONS[$error],
        ], $status);

        foreach ($exception->getHttpHeaders() as $name => $value) {
            $response->headers->set($name, $value);
        }

        return $response;
    }

    public function toAuthorizationRedirect(
        string $error,
        AuthorizationRequestInterface $authorization,
    ): HttpResponse {
        if ($error !== 'login_required' && $error !== 'consent_required') {
            throw new InvalidArgumentException('Unsupported non-interactive authorization error.');
        }

        $state = $authorization->getState();

        if ($state === null) {
            throw new LogicException('A validated authorization request must contain state.');
        }

        $redirectUri = $this->authorizationRedirectUri($authorization);

        if ($redirectUri === null || $redirectUri === '') {
            throw new LogicException('A validated authorization request must contain a redirect URI.');
        }

        $separator = str_contains($redirectUri, '?') ? '&' : '?';
        $location = $redirectUri.$separator.http_build_query([
            'error' => $error,
            'state' => $state,
        ], '', '&', PHP_QUERY_RFC3986);

        return response('', 302, ['Location' => $location]);
    }

    public function authorizationRedirectUri(AuthorizationRequestInterface $authorization): ?string
    {
        $redirectUri = $authorization->getRedirectUri();

        if ($redirectUri !== null) {
            return $redirectUri;
        }

        $registeredRedirectUris = $authorization->getClient()->getRedirectUri();

        return is_array($registeredRedirectUris) ? ($registeredRedirectUris[0] ?? null) : $registeredRedirectUris;
    }
}
