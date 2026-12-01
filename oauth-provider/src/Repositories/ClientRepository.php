<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Repositories;

use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use PanelAuth\OAuthProvider\Entities\ClientEntity;
use PanelAuth\OAuthProvider\Exceptions\InvalidClientSecretException;
use PanelAuth\OAuthProvider\Exceptions\InvalidRedirectUriException;
use PanelAuth\OAuthProvider\Models\OAuthClient;
use PanelAuth\OAuthProvider\Services\OAuthClientSecret;
use PanelAuth\OAuthProvider\Services\RedirectUriValidator;

final class ClientRepository implements ClientRepositoryInterface
{
    private const SUPPORTED_GRANT_TYPES = ['authorization_code', 'refresh_token'];

    public function __construct(
        private readonly OAuthClientSecret $clientSecret,
        private readonly RedirectUriValidator $redirectUriValidator,
        private readonly bool $allowLoopbackHttp = false,
    ) {}

    public function getClientEntity(string $clientIdentifier): ?ClientEntityInterface
    {
        $client = $this->findActiveClient($clientIdentifier);
        $redirectUris = $client === null ? null : $this->parseRedirectUris($client->redirect_uris);

        if ($client === null || $redirectUris === null) {
            return null;
        }

        return new ClientEntity(
            $client->client_id,
            $client->name,
            $redirectUris,
            $client->isConfidential(),
        );
    }

    public function validateClient(string $clientIdentifier, ?string $clientSecret, ?string $grantType): bool
    {
        if ($grantType === null || ! in_array($grantType, self::SUPPORTED_GRANT_TYPES, true)) {
            return false;
        }

        $client = $this->findActiveClient($clientIdentifier, lock: true);

        if ($client === null || $this->parseRedirectUris($client->redirect_uris) === null) {
            return false;
        }

        if ($client->isPublic()) {
            return $clientSecret === null || $clientSecret === '';
        }

        if ($clientSecret === null || $client->secret_hash === null) {
            return false;
        }

        try {
            return $this->clientSecret->verify($clientSecret, $client->secret_hash);
        } catch (InvalidClientSecretException) {
            return false;
        }
    }

    /**
     * Loads an active client for token issuance under a row lock.
     *
     * Token issuance runs inside one transaction, so this locking read is held
     * until commit. A concurrent administrator secret rotation also locks the
     * client row; whichever transaction commits first wins, so a secret that
     * was valid at validation time cannot be used to finish issuance after the
     * secret has been rotated. When no transaction is open the database
     * releases the lock immediately, preserving read-only behaviour.
     */
    private function findActiveClient(string $clientIdentifier, bool $lock = false): ?OAuthClient
    {
        $query = OAuthClient::usable()->where('client_id', $clientIdentifier);

        if ($lock) {
            $query->lockForUpdate();
        }

        return $query->first();
    }

    /** @return  list<string>|null  */
    private function parseRedirectUris(mixed $redirectUris): ?array
    {
        if (! is_array($redirectUris) || ! array_is_list($redirectUris) || $redirectUris === []) {
            return null;
        }

        $validatedRedirectUris = [];

        foreach ($redirectUris as $redirectUri) {
            if (! is_string($redirectUri)) {
                return null;
            }

            try {
                $this->redirectUriValidator->validateRegistration($redirectUri, $this->allowLoopbackHttp);
            } catch (InvalidRedirectUriException) {
                return null;
            }

            $validatedRedirectUris[] = $redirectUri;
        }

        return $validatedRedirectUris;
    }
}
