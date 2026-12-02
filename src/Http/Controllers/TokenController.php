<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\Exception\OAuthServerException;
use Nyholm\Psr7\Response as PsrResponse;
use PanelAuth\OAuthProvider\Http\OAuthErrorResponder;
use PanelAuth\OAuthProvider\Http\Psr7HttpAdapter;
use PanelAuth\OAuthProvider\Services\OAuthTokenExchange;
use Psr\Http\Message\ResponseInterface;
use Symfony\Component\HttpFoundation\Response;
use Throwable;

final class TokenController
{
    public function __invoke(
        Request $request,
        AuthorizationServer $server,
        Psr7HttpAdapter $adapter,
        OAuthTokenExchange $exchange,
        OAuthErrorResponder $errorResponder,
    ): Response {
        try {
            $response = $exchange->run(
                fn (): ResponseInterface => $server->respondToAccessTokenRequest(
                    $adapter->fromLaravel($request),
                    new PsrResponse,
                ),
            );

            return $adapter->toLaravel($response);
        } catch (OAuthServerException $exception) {
            return $errorResponder->toLaravel($exception);
        } catch (Throwable $exception) {
            Log::error('OAuth token request failed.', ['exception' => $exception::class]);

            return $errorResponder->toLaravel(OAuthServerException::serverError('unexpected'));
        }
    }
}
