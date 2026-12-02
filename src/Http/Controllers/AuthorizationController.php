<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Http\Controllers;

use App\Models\User;
use Illuminate\Http\Request;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\RequestTypes\AuthorizationRequestInterface;
use LogicException;
use PanelAuth\OAuthProvider\Entities\UserEntity;
use PanelAuth\OAuthProvider\Http\Middleware\PrepareOAuthAuthorization;
use PanelAuth\OAuthProvider\Http\Middleware\PreserveOAuthParameters;
use PanelAuth\OAuthProvider\Http\OAuthErrorResponder;
use PanelAuth\OAuthProvider\Services\AuthorizationRequestResumeStore;
use PanelAuth\OAuthProvider\Services\ConsentRequestStore;
use Symfony\Component\HttpFoundation\Response;

final class AuthorizationController
{
    public function __invoke(
        Request $request,
        ConsentRequestStore $consentRequests,
        AuthorizationRequestResumeStore $resumeRequests,
        OAuthErrorResponder $errorResponder,
    ): Response {
        try {
            $authorization = $request->attributes->get(PrepareOAuthAuthorization::AUTHORIZATION_ATTRIBUTE);

            if (! $authorization instanceof AuthorizationRequestInterface) {
                throw new LogicException('The authorization request was not prepared.');
            }

            $user = $request->user();

            if (! $user instanceof User) {
                throw new LogicException('The authorization route requires a Pelican user.');
            }

            $userIdentifier = (new UserEntity($user))->getIdentifier();
            $resumeId = $request->attributes->get(PrepareOAuthAuthorization::RESUME_ID_ATTRIBUTE);

            if (is_string($resumeId)
                && $resumeRequests->consume($request, $resumeId, $userIdentifier) === null) {
                throw OAuthServerException::invalidRequest('oauth_provider_resume');
            }

            if ($request->attributes->get(PrepareOAuthAuthorization::PROMPT_NONE_ATTRIBUTE) === true) {
                return $errorResponder->toAuthorizationRedirect('consent_required', $authorization);
            }

            $authTime = $request->attributes->get(PrepareOAuthAuthorization::AUTHENTICATION_TIME_ATTRIBUTE);

            if ($authTime !== null && ! is_int($authTime)) {
                throw new LogicException('The prepared authentication time is invalid.');
            }

            $nonce = $request->attributes->get(PreserveOAuthParameters::NONCE_ATTRIBUTE);
            $nonce = is_string($nonce) && $nonce !== '' ? $nonce : null;
            $requestId = $consentRequests->create($request, $userIdentifier, $authorization, $nonce, $authTime);
            $redirectUri = $errorResponder->authorizationRedirectUri($authorization);

            if ($redirectUri === null || $redirectUri === '') {
                throw new LogicException('The validated authorization request has no redirect URI.');
            }

            return response()->view('oauth-provider::consent', [
                'clientName' => $authorization->getClient()->getName(),
                'redirectUri' => $redirectUri,
                'scopes' => array_map(
                    static fn ($scope): string => $scope->getIdentifier(),
                    $authorization->getScopes(),
                ),
                'requestId' => $requestId,
            ]);
        } catch (OAuthServerException $exception) {
            return $errorResponder->toLaravel($exception);
        }
    }
}
