<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\ResponseTypes;

use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\ResponseTypes\BearerTokenResponse;
use LogicException;
use PanelAuth\OAuthProvider\Services\JwtTokenService;
use PanelAuth\OAuthProvider\Services\OAuthContext;

final class OidcBearerTokenResponse extends BearerTokenResponse
{
    public function __construct(
        private readonly OAuthContext $context,
        private readonly JwtTokenService $jwtService,
    ) {}

    protected function getExtraParams(AccessTokenEntityInterface $accessToken): array
    {
        $extraParams = parent::getExtraParams($accessToken);
        $extraParams['scope'] = implode(' ', array_map(
            static fn (ScopeEntityInterface $scope): string => $scope->getIdentifier(),
            $accessToken->getScopes(),
        ));

        if ($this->context->authorizationCodeId() === null || ! $this->hasOpenIdScope($accessToken)) {
            return $extraParams;
        }

        $userIdentifier = $accessToken->getUserIdentifier()
            ?? throw new LogicException('An OIDC access token requires a user.');
        $extraParams['id_token'] = $this->jwtService->issueIdToken(
            $userIdentifier,
            $accessToken->getClient()->getIdentifier(),
            $this->context->authorizationNonce(),
            $this->context->authorizationAuthenticationTime(),
        );

        return $extraParams;
    }

    private function hasOpenIdScope(AccessTokenEntityInterface $accessToken): bool
    {
        foreach ($accessToken->getScopes() as $scope) {
            if ($scope->getIdentifier() === 'openid') {
                return true;
            }
        }

        return false;
    }
}
