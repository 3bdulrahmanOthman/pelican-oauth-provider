<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Grant;

use DateInterval;
use Exception;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\RefreshTokenGrant;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\RequestEvent;
use Psr\Http\Message\ServerRequestInterface;
use stdClass;

final class SecureRefreshTokenGrant extends RefreshTokenGrant
{
    use ValidatesClientAuthentication;

    public function __construct(RefreshTokenRepositoryInterface $refreshTokenRepository)
    {
        parent::__construct($refreshTokenRepository);
        $this->setRefreshTokenTTL(new DateInterval('P30D'));
    }

    /** @return array<string, mixed> */
    protected function validateOldRefreshToken(ServerRequestInterface $request, string $clientId): array
    {
        $encryptedRefreshToken = $this->getRequestParameter('refresh_token', $request);

        if ($encryptedRefreshToken === null) {
            throw OAuthServerException::invalidRequest('refresh_token');
        }

        try {
            $refreshTokenPayload = json_decode($this->decrypt($encryptedRefreshToken));
        } catch (Exception) {
            throw OAuthServerException::invalidRefreshToken();
        }

        if (! $refreshTokenPayload instanceof stdClass
            || ! isset($refreshTokenPayload->client_id, $refreshTokenPayload->refresh_token_id)
            || ! is_string($refreshTokenPayload->client_id)
            || ! is_string($refreshTokenPayload->refresh_token_id)
            || $refreshTokenPayload->refresh_token_id === '') {
            throw OAuthServerException::invalidRefreshToken();
        }

        if ($refreshTokenPayload->client_id !== $clientId) {
            $this->getEmitter()->emit(new RequestEvent(RequestEvent::REFRESH_TOKEN_CLIENT_FAILED, $request));

            throw OAuthServerException::invalidRefreshToken();
        }

        if ($this->refreshTokenRepository->isRefreshTokenRevoked($refreshTokenPayload->refresh_token_id)) {
            throw OAuthServerException::invalidRefreshToken();
        }

        return parent::validateOldRefreshToken($request, $clientId);
    }
}
