<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Grant;

use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\RequestEvent;
use Psr\Http\Message\ServerRequestInterface;

trait ValidatesClientAuthentication
{
    protected function validateClient(ServerRequestInterface $request): ClientEntityInterface
    {
        [$clientId, $clientSecret] = $this->getClientCredentials($request);
        $client = $this->getClientEntityOrFail($clientId, $request);

        if ($client->isConfidential()
            && ($clientSecret === ''
                || ! $this->clientRepository->validateClient($clientId, $clientSecret, $this->getIdentifier()))) {
            $this->getEmitter()->emit(new RequestEvent(RequestEvent::CLIENT_AUTHENTICATION_FAILED, $request));

            throw OAuthServerException::invalidClient($request);
        }

        return $client;
    }
}
