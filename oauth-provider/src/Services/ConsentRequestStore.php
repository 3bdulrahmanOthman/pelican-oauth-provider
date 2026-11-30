<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Services;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Date;
use InvalidArgumentException;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\RequestTypes\AuthorizationRequestInterface;
use LogicException;

/**
 * @phpstan-type ConsentRecord array{
 *     user_uuid: string,
 *     client_id: string,
 *     query: array<string, string|null>,
 *     auth_time: int|null,
 *     fingerprint: string,
 *     created_at: int,
 *     expires_at: int
 * }
 */
final class ConsentRequestStore
{
    private const SESSION_KEY = 'oauth-provider.authorization_requests';

    private const MAX_PENDING_REQUESTS = 10;

    public function create(
        Request $request,
        string $userUuid,
        AuthorizationRequestInterface $authorization,
        ?string $nonce,
        ?int $authTime = null,
    ): string {
        $lifetime = config('oauth-provider.consent_lifetime_seconds', 600);

        if (! is_int($lifetime) || $lifetime < 1) {
            throw new InvalidArgumentException('The OAuth provider consent lifetime configuration is invalid.');
        }

        $now = Date::now();
        $requests = $request->session()->get(self::SESSION_KEY, []);

        if (! is_array($requests)) {
            $requests = [];
        }

        foreach ($requests as $requestId => $record) {
            if (! is_string($requestId) || ! $this->isRecord($record) || $record['expires_at'] <= $now->getTimestamp()) {
                unset($requests[$requestId]);
            }
        }

        $query = $this->validatedQuery($authorization, $nonce);

        if ($authTime !== null && ($authTime < 1 || $authTime > $now->getTimestamp() + 60)) {
            throw new LogicException('The recorded authentication time is invalid.');
        }

        if (count($requests) >= self::MAX_PENDING_REQUESTS) {
            throw OAuthServerException::invalidRequest('pending_consent_requests');
        }

        $requestId = bin2hex(random_bytes(32));

        while (isset($requests[$requestId])) {
            $requestId = bin2hex(random_bytes(32));
        }

        $requests[$requestId] = [
            'user_uuid' => $userUuid,
            'client_id' => $authorization->getClient()->getIdentifier(),
            'query' => $query,
            'auth_time' => $authTime,
            'fingerprint' => $this->fingerprint($query, $authTime),
            'created_at' => $now->getTimestamp(),
            'expires_at' => $now->getTimestamp() + $lifetime,
        ];

        $request->session()->put(self::SESSION_KEY, $requests);

        return $requestId;
    }

    /** @return ConsentRecord|null */
    public function consume(Request $request, string $requestId, string $userUuid): ?array
    {
        if (preg_match('/\A[0-9a-f]{64}\z/D', $requestId) !== 1) {
            return null;
        }

        $requests = $request->session()->get(self::SESSION_KEY, []);

        if (! is_array($requests)) {
            return null;
        }

        $record = $requests[$requestId] ?? null;

        if (! $this->isRecord($record)
            || ! hash_equals($record['user_uuid'], $userUuid)
            || ! hash_equals($record['client_id'], $record['query']['client_id'] ?? '')
            || ! hash_equals($record['fingerprint'], $this->fingerprint($record['query'], $record['auth_time']))
            || $record['expires_at'] <= Date::now()->getTimestamp()) {
            unset($requests[$requestId]);
            $request->session()->put(self::SESSION_KEY, $requests);

            return null;
        }

        $remainingSeconds = $record['expires_at'] - Date::now()->getTimestamp();

        if (! Cache::add('oauth-provider:consent:consumed:'.hash('sha256', $requestId), true, max(1, $remainingSeconds))) {
            return null;
        }

        unset($requests[$requestId]);
        $request->session()->put(self::SESSION_KEY, $requests);

        return $record;
    }

    /** @return array<string, string|null> */
    private function validatedQuery(AuthorizationRequestInterface $authorization, ?string $nonce): array
    {
        $state = $authorization->getState();
        $codeChallenge = $authorization->getCodeChallenge();
        $codeChallengeMethod = $authorization->getCodeChallengeMethod();

        if ($state === null || $codeChallenge === null || $codeChallengeMethod !== 'S256') {
            throw new LogicException('The validated authorization request is incomplete.');
        }

        return [
            'response_type' => 'code',
            'client_id' => $authorization->getClient()->getIdentifier(),
            'redirect_uri' => $authorization->getRedirectUri(),
            'scope' => implode(' ', array_map(
                static fn (ScopeEntityInterface $scope): string => $scope->getIdentifier(),
                $authorization->getScopes(),
            )),
            'state' => $state,
            'code_challenge' => $codeChallenge,
            'code_challenge_method' => $codeChallengeMethod,
            'nonce' => $nonce,
        ];
    }

    /** @param array<string, string|null> $query */
    private function fingerprint(array $query, ?int $authTime): string
    {
        return hash('sha256', json_encode([$query, $authTime], JSON_THROW_ON_ERROR));
    }

    /**
     * @phpstan-assert-if-true ConsentRecord $record
     */
    private function isRecord(mixed $record): bool
    {
        if (! is_array($record)
            || ! isset($record['user_uuid'], $record['client_id'], $record['query'], $record['fingerprint'])
            || ! array_key_exists('auth_time', $record)
            || ! is_array($record['query'])
            || array_keys($record['query']) !== [
                'response_type',
                'client_id',
                'redirect_uri',
                'scope',
                'state',
                'code_challenge',
                'code_challenge_method',
                'nonce',
            ]
            || ! is_string($record['user_uuid'])
            || $record['user_uuid'] === ''
            || ! is_string($record['client_id'])
            || $record['client_id'] === ''
            || ! is_string($record['fingerprint'])
            || preg_match('/\A[0-9a-f]{64}\z/D', $record['fingerprint']) !== 1
            || ! isset($record['created_at'], $record['expires_at'])
            || ! is_int($record['created_at'])
            || ! is_int($record['expires_at'])
            || $record['created_at'] < 1
            || $record['expires_at'] <= $record['created_at']
            || ($record['auth_time'] !== null
                && (! is_int($record['auth_time'])
                    || $record['auth_time'] < 1
                    || $record['auth_time'] > $record['created_at'] + 60))) {
            return false;
        }

        foreach ($record['query'] as $value) {
            if ($value !== null && ! is_string($value)) {
                return false;
            }
        }

        return $record['query']['response_type'] === 'code'
            && $record['query']['client_id'] === $record['client_id']
            && ($record['query']['redirect_uri'] === null || $record['query']['redirect_uri'] !== '')
            && $record['query']['scope'] !== ''
            && $record['query']['scope'] !== null
            && $record['query']['state'] !== ''
            && $record['query']['state'] !== null
            && $record['query']['code_challenge'] !== ''
            && $record['query']['code_challenge'] !== null
            && $record['query']['code_challenge_method'] === 'S256';
    }
}
