<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\ResponseTypes;

use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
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

        if ($this->context->authorizationCodeId() === null || ! $this->hasOpenIdScope($accessToken)) {
            return $extraParams;
        }

        $userIdentifier = $accessToken->getUserIdentifier()
            ?? throw new LogicException('An OIDC access token requires a user.');
        $authenticatedAt = $this->context->authenticatedAt()
            ?? throw new LogicException('An OIDC authorization code requires an authentication time.');

        $extraParams['id_token'] = $this->jwtService->issueIdToken(
            $userIdentifier,
            $accessToken->getClient()->getIdentifier(),
            $this->context->authorizationNonce(),
            $authenticatedAt,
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
