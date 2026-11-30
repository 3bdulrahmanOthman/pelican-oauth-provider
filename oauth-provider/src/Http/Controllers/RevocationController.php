<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use League\OAuth2\Server\Exception\OAuthServerException;
use PanelAuth\OAuthProvider\Http\OAuthErrorResponder;
use PanelAuth\OAuthProvider\Http\Psr7HttpAdapter;
use PanelAuth\OAuthProvider\Services\OAuthClientAuthenticator;
use PanelAuth\OAuthProvider\Services\OAuthRevocationService;
use Symfony\Component\HttpFoundation\Response;
use Throwable;

final class RevocationController
{
    private const MAX_TOKEN_LENGTH = 16_384;

    public function __invoke(
        Request $request,
        Psr7HttpAdapter $adapter,
        OAuthClientAuthenticator $authenticator,
        OAuthRevocationService $revocations,
        OAuthErrorResponder $errorResponder,
    ): Response {
        try {
            $psrRequest = $adapter->fromLaravel($request);
            $client = $authenticator->authenticate($psrRequest);
            $token = $request->post('token');
            $hint = $request->post('token_type_hint');

            if (! is_string($token) || $token === '' || strlen($token) > self::MAX_TOKEN_LENGTH
                || ($hint !== null && (! is_string($hint) || strlen($hint) > 64))) {
                throw OAuthServerException::invalidRequest('token');
            }

            $revocations->revoke($token, $client->getIdentifier());

            return response('', 200, ['Cache-Control' => 'no-store, private']);
        } catch (OAuthServerException $exception) {
            return $errorResponder->toLaravel($exception);
        } catch (Throwable $exception) {
            Log::error('OAuth token revocation failed.', ['exception' => $exception::class]);

            return $errorResponder->toLaravel(OAuthServerException::serverError('unexpected'));
        }
    }
}
