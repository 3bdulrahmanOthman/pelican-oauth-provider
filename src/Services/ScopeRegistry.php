<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Services;

use PanelAuth\OAuthProvider\Exceptions\InvalidScopeException;

final class ScopeRegistry
{
    private const SUPPORTED_SCOPES = ['openid', 'profile', 'email'];

    private const SCOPE_PATTERN = '/\A[\x21\x23-\x5B\x5D-\x7E]+(?: [\x21\x23-\x5B\x5D-\x7E]+)*\z/';

    private const MAX_LENGTH = 1024;

    /** @return list<string> */
    public function parse(string $scope): array
    {
        if ($scope === '' || strlen($scope) > self::MAX_LENGTH || preg_match(self::SCOPE_PATTERN, $scope) !== 1) {
            throw new InvalidScopeException;
        }

        $scopes = explode(' ', $scope);

        foreach ($scopes as $requestedScope) {
            if (! in_array($requestedScope, self::SUPPORTED_SCOPES, true)) {
                throw new InvalidScopeException;
            }
        }

        return array_values(array_unique($scopes));
    }

    /**
     * @param  list<mixed>  $requestedScopes
     * @param  array<mixed>  $allowedScopes
     */
    public function assertRequestedScopesAllowed(array $requestedScopes, array $allowedScopes): void
    {
        $requestedScopes = $this->normalizeScopeList($requestedScopes);
        $allowedScopes = $this->normalizeScopeList($allowedScopes);

        if ($requestedScopes === []) {
            throw new InvalidScopeException;
        }

        foreach ($requestedScopes as $requestedScope) {
            if (! in_array($requestedScope, $allowedScopes, true)) {
                throw new InvalidScopeException;
            }
        }
    }

    /**
     * @param  array<mixed>  $scopes
     * @return list<string>
     */
    private function normalizeScopeList(array $scopes): array
    {
        $normalized = [];

        foreach ($scopes as $scope) {
            if (! is_string($scope) || ! in_array($scope, self::SUPPORTED_SCOPES, true)) {
                throw new InvalidScopeException;
            }

            $normalized[] = $scope;
        }

        return $normalized;
    }
}
