<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Services;

use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use Psr\Http\Message\ServerRequestInterface;

final class OAuthClientAuthenticator
{
    private const MAX_CREDENTIAL_LENGTH = 1024;

    public function __construct(private readonly ClientRepositoryInterface $clients) {}

    public function authenticate(ServerRequestInterface $request): ClientEntityInterface
    {
        $body = (array) $request->getParsedBody();
        $authorization = $request->getHeaderLine('Authorization');
        $basicCredentials = $authorization === '' ? null : $this->decodeBasicCredentials($authorization);
        $hasBodyCredentials = array_key_exists('client_id', $body) || array_key_exists('client_secret', $body);

        if (($authorization !== '' && $basicCredentials === null)
            || ($basicCredentials !== null && $hasBodyCredentials)) {
            throw OAuthServerException::invalidRequest('authorization');
        }

        [$clientId, $clientSecret] = $basicCredentials ?? [
            $this->parameter($body, 'client_id'),
            $this->parameter($body, 'client_secret'),
        ];

        if ($clientId === null) {
            throw OAuthServerException::invalidRequest('client_id');
        }

        $client = $this->clients->getClientEntity($clientId);

        if (! $client instanceof ClientEntityInterface) {
            throw OAuthServerException::invalidClient($request);
        }

        if ($client->isConfidential() && ($clientSecret === null || $clientSecret === '')) {
            throw OAuthServerException::invalidClient($request);
        }

        if (! $this->clients->validateClient($clientId, $clientSecret, 'refresh_token')) {
            throw OAuthServerException::invalidClient($request);
        }

        return $client;
    }

    /** @return array{0:string,1:string} */
    private function decodeBasicCredentials(string $authorization): array
    {
        if (preg_match('/\ABasic +(\S+)\z/i', $authorization, $matches) !== 1) {
            throw OAuthServerException::invalidRequest('authorization');
        }

        $decoded = base64_decode($matches[1], true);

        if ($decoded === false || ! str_contains($decoded, ':')) {
            throw OAuthServerException::invalidRequest('authorization');
        }

        [$clientId, $clientSecret] = explode(':', $decoded, 2);
        $clientId = urldecode($clientId);
        $clientSecret = urldecode($clientSecret);

        if ($clientId === '' || strlen($clientId) > self::MAX_CREDENTIAL_LENGTH
            || strlen($clientSecret) > self::MAX_CREDENTIAL_LENGTH) {
            throw OAuthServerException::invalidRequest('authorization');
        }

        return [$clientId, $clientSecret];
    }

    /** @param array<array-key, mixed> $parameters */
    private function parameter(array $parameters, string $name): ?string
    {
        $value = $parameters[$name] ?? null;

        if ($value === null) {
            return null;
        }

        if (! is_scalar($value)) {
            throw OAuthServerException::invalidRequest($name);
        }

        $value = trim((string) $value);

        if (strlen($value) > self::MAX_CREDENTIAL_LENGTH) {
            throw OAuthServerException::invalidRequest($name);
        }

        return $value === '' ? null : $value;
    }
}
