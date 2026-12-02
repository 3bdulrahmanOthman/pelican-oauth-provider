<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Grant;

use DateInterval;
use Exception;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\AuthCodeGrant;
use League\OAuth2\Server\Repositories\AuthCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\RequestEvent;
use League\OAuth2\Server\RequestTypes\AuthorizationRequestInterface;
use League\OAuth2\Server\ResponseTypes\ResponseTypeInterface;
use PanelAuth\OAuthProvider\Exceptions\InvalidPkceException;
use PanelAuth\OAuthProvider\Services\PkceValidator;
use PanelAuth\OAuthProvider\Services\RedirectUriValidator;
use Psr\Http\Message\ServerRequestInterface;
use stdClass;

final class SecureAuthCodeGrant extends AuthCodeGrant
{
    use ValidatesClientAuthentication;

    public function __construct(
        AuthCodeRepositoryInterface $authCodeRepository,
        RefreshTokenRepositoryInterface $refreshTokenRepository,
        DateInterval $authCodeTTL,
        private readonly RedirectUriValidator $redirectUriValidator,
        private readonly PkceValidator $pkceValidator,
    ) {
        parent::__construct($authCodeRepository, $refreshTokenRepository, $authCodeTTL);
        $this->setRefreshTokenTTL(new DateInterval('P30D'));
    }

    public function validateAuthorizationRequest(ServerRequestInterface $request): AuthorizationRequestInterface
    {
        $state = $this->getQueryStringParameter('state', $request);
        $codeChallenge = $this->getQueryStringParameter('code_challenge', $request);
        $codeChallengeMethod = $this->getQueryStringParameter('code_challenge_method', $request);

        if ($state === null) {
            throw OAuthServerException::invalidRequest('state');
        }

        if ($codeChallenge === null || $codeChallengeMethod !== 'S256') {
            throw OAuthServerException::invalidRequest('code_challenge_method');
        }

        try {
            $this->pkceValidator->validateChallenge($codeChallenge);
        } catch (InvalidPkceException) {
            throw OAuthServerException::invalidRequest('code_challenge');
        }

        $authorizationRequest = parent::validateAuthorizationRequest($request);

        $this->scopeRepository->finalizeScopes(
            $authorizationRequest->getScopes(),
            $this->getIdentifier(),
            $authorizationRequest->getClient(),
        );

        return $authorizationRequest;
    }

    protected function getQueryStringParameter(
        string $parameter,
        ServerRequestInterface $request,
        ?string $default = null,
    ): ?string {
        if ($parameter === 'state') {
            $state = $request->getQueryParams()['state'] ?? null;

            if (is_string($state) && $state !== '') {
                return $state;
            }
        }

        return parent::getQueryStringParameter($parameter, $request, $default);
    }

    protected function validateRedirectUri(
        string $redirectUri,
        ClientEntityInterface $client,
        ServerRequestInterface $request,
    ): void {
        $registeredRedirectUris = $client->getRedirectUri();

        if (is_string($registeredRedirectUris)) {
            $registeredRedirectUris = [$registeredRedirectUris];
        }

        foreach ($registeredRedirectUris as $registeredRedirectUri) {
            if ($this->redirectUriValidator->isExactMatch($registeredRedirectUri, $redirectUri)) {
                return;
            }
        }

        $this->getEmitter()->emit(new RequestEvent(RequestEvent::CLIENT_AUTHENTICATION_FAILED, $request));

        throw OAuthServerException::invalidClient($request);
    }

    public function respondToAccessTokenRequest(
        ServerRequestInterface $request,
        ResponseTypeInterface $responseType,
        DateInterval $accessTokenTTL,
    ): ResponseTypeInterface {
        $client = $this->validateClient($request);
        $encryptedAuthCode = $this->getRequestParameter('code', $request);

        if ($encryptedAuthCode === null) {
            throw OAuthServerException::invalidRequest('code');
        }

        try {
            $authCodePayload = json_decode($this->decrypt($encryptedAuthCode));
        } catch (Exception) {
            throw OAuthServerException::invalidRequest('code');
        }

        if (! $authCodePayload instanceof stdClass
            || ! isset($authCodePayload->client_id, $authCodePayload->auth_code_id)
            || ! is_string($authCodePayload->client_id)
            || ! is_string($authCodePayload->auth_code_id)
            || $authCodePayload->auth_code_id === ''
            || ! property_exists($authCodePayload, 'redirect_uri')
            || ($authCodePayload->redirect_uri !== null && ! is_string($authCodePayload->redirect_uri))
            || ! isset($authCodePayload->code_challenge, $authCodePayload->code_challenge_method)
            || ! is_string($authCodePayload->code_challenge)
            || $authCodePayload->code_challenge_method !== 'S256') {
            throw OAuthServerException::invalidRequest('code');
        }

        if ($authCodePayload->client_id !== $client->getIdentifier()) {
            throw OAuthServerException::invalidRequest('code');
        }

        $redirectUri = $this->getRequestParameter('redirect_uri', $request);

        if (($authCodePayload->redirect_uri !== null && $redirectUri === null)
            || ($redirectUri !== null && $authCodePayload->redirect_uri !== $redirectUri)) {
            throw OAuthServerException::invalidRequest('redirect_uri');
        }

        $codeVerifier = $this->getRequestParameter('code_verifier', $request);

        if ($codeVerifier === null) {
            throw OAuthServerException::invalidRequest('code_verifier');
        }

        try {
            $validCodeVerifier = $this->pkceValidator->verify($codeVerifier, $authCodePayload->code_challenge);
        } catch (InvalidPkceException) {
            throw OAuthServerException::invalidRequest('code_verifier');
        }

        if (! $validCodeVerifier) {
            throw OAuthServerException::invalidGrant();
        }

        if ($this->authCodeRepository->isAuthCodeRevoked($authCodePayload->auth_code_id)) {
            throw OAuthServerException::invalidGrant();
        }

        return parent::respondToAccessTokenRequest($request, $responseType, $accessTokenTTL);
    }
}
