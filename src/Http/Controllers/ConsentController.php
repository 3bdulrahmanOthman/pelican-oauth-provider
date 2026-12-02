<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Http\Controllers;

use App\Models\User;
use Illuminate\Http\Request;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\Exception\OAuthServerException;
use LogicException;
use Nyholm\Psr7\Response as PsrResponse;
use PanelAuth\OAuthProvider\Entities\UserEntity;
use PanelAuth\OAuthProvider\Http\OAuthErrorResponder;
use PanelAuth\OAuthProvider\Http\Psr7HttpAdapter;
use PanelAuth\OAuthProvider\Services\ConsentRequestStore;
use PanelAuth\OAuthProvider\Services\OAuthContext;
use Symfony\Component\HttpFoundation\Response;

final class ConsentController
{
    public function __invoke(
        Request $request,
        AuthorizationServer $server,
        Psr7HttpAdapter $adapter,
        ConsentRequestStore $consentRequests,
        OAuthContext $context,
        OAuthErrorResponder $errorResponder,
    ): Response {
        try {
            $requestId = $request->input('request_id');
            $decision = $request->input('decision');

            if (! is_string($requestId) || ! is_string($decision) || ! in_array($decision, ['approve', 'deny'], true)) {
                throw OAuthServerException::invalidRequest('decision');
            }

            $user = $request->user();

            if (! $user instanceof User) {
                throw new LogicException('The consent route requires a Pelican user.');
            }

            $userEntity = new UserEntity($user);
            $record = $consentRequests->consume($request, $requestId, $userEntity->getIdentifier());

            if ($record === null) {
                throw OAuthServerException::invalidRequest('request_id');
            }

            $authorization = $server->validateAuthorizationRequest(
                $adapter->fromLaravel($request)->withQueryParams($record['query']),
            );

            if (! hash_equals($record['client_id'], $authorization->getClient()->getIdentifier())) {
                throw OAuthServerException::invalidRequest('client_id');
            }

            $context->setAuthorizationNonce($record['query']['nonce']);
            $context->setAuthorizationAuthenticationTime($record['auth_time']);
            $authorization->setUser($userEntity);
            $authorization->setAuthorizationApproved($decision === 'approve');

            return $adapter->toLaravel($server->completeAuthorizationRequest($authorization, new PsrResponse));
        } catch (OAuthServerException $exception) {
            return $errorResponder->toLaravel($exception);
        }
    }
}
