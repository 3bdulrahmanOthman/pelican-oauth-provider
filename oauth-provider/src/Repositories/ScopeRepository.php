<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Repositories;

use Illuminate\Support\Facades\DB;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use PanelAuth\OAuthProvider\Entities\ScopeEntity;
use PanelAuth\OAuthProvider\Exceptions\InvalidScopeException;
use PanelAuth\OAuthProvider\Models\OAuthClient;
use PanelAuth\OAuthProvider\Services\ScopeRegistry;

final class ScopeRepository implements ScopeRepositoryInterface
{
    private const SUPPORTED_GRANT_TYPES = ['authorization_code', 'refresh_token'];

    public function __construct(private readonly ScopeRegistry $scopeRegistry) {}

    public function getScopeEntityByIdentifier(string $identifier): ?ScopeEntityInterface
    {
        try {
            $this->scopeRegistry->parse($identifier);
        } catch (InvalidScopeException) {
            return null;
        }

        return new ScopeEntity($identifier);
    }

    /**
     * @param  list<ScopeEntityInterface>  $scopes
     * @return list<ScopeEntityInterface>
     */
    public function finalizeScopes(
        array $scopes,
        string $grantType,
        ClientEntityInterface $clientEntity,
        ?string $userIdentifier = null,
        ?string $authCodeId = null,
    ): array {
        if (! in_array($grantType, self::SUPPORTED_GRANT_TYPES, true)) {
            throw OAuthServerException::unauthorizedClient();
        }

        $client = OAuthClient::usable()->where('client_id', $clientEntity->getIdentifier())->first();

        if ($client === null) {
            throw OAuthServerException::invalidGrant('Client authentication failed.');
        }

        if ($userIdentifier !== null && ! DB::table('users')->where('uuid', $userIdentifier)->exists()) {
            throw OAuthServerException::invalidGrant('The token user no longer exists.');
        }

        $requestedScopes = array_map(
            static fn (ScopeEntityInterface $scope): string => $scope->getIdentifier(),
            $scopes,
        );

        $allowedScopes = $client->scopes;

        if (! is_array($allowedScopes)) {
            throw OAuthServerException::invalidScope('The requested scopes are not allowed for this client.');
        }

        try {
            $this->scopeRegistry->assertRequestedScopesAllowed($requestedScopes, $allowedScopes);
        } catch (InvalidScopeException) {
            throw OAuthServerException::invalidScope('The requested scopes are not allowed for this client.');
        }

        return $scopes;
    }
}
