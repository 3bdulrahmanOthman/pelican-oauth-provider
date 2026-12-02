<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Services;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Date;
use InvalidArgumentException;

/**
 * @phpstan-type AuthorizationResumeRecord array{
 *     user_uuid: string|null,
 *     parameters: array<string, string>,
 *     fingerprint: string,
 *     created_at: int,
 *     expires_at: int
 * }
 */
final class AuthorizationRequestResumeStore
{
    private const SESSION_KEY = 'oauth-provider.authorization_resume_requests';

    private const MAX_PENDING_REQUESTS = 10;

    private const ALLOWED_PARAMETERS = [
        'response_type',
        'client_id',
        'redirect_uri',
        'scope',
        'state',
        'code_challenge',
        'code_challenge_method',
        'nonce',
        'response_mode',
        'prompt',
        'max_age',
        'id_token_hint',
    ];

    /** @param array<string, string> $parameters */
    public function create(Request $request, array $parameters, ?string $userUuid): string
    {
        $lifetime = config('oauth-provider.consent_lifetime_seconds', 600);

        if (! is_int($lifetime) || $lifetime < 1) {
            throw new InvalidArgumentException('The OAuth provider consent lifetime configuration is invalid.');
        }

        $now = Date::now()->getTimestamp();
        $requests = $this->pendingRequests($request);
        $requestId = $this->newIdentifier($requests);

        $requests[$requestId] = [
            'user_uuid' => $userUuid,
            'parameters' => $parameters,
            'fingerprint' => $this->fingerprint($parameters),
            'created_at' => $now,
            'expires_at' => $now + $lifetime,
        ];

        while (count($requests) > self::MAX_PENDING_REQUESTS) {
            unset($requests[array_key_first($requests)]);
        }

        $request->session()->put(self::SESSION_KEY, $requests);

        return $requestId;
    }

    /** @return AuthorizationResumeRecord|null */
    public function find(Request $request, string $requestId, ?string $userUuid): ?array
    {
        if (preg_match('/\A[0-9a-f]{64}\z/D', $requestId) !== 1) {
            return null;
        }

        $requests = $this->pendingRequests($request);
        $record = $requests[$requestId] ?? null;

        if (! $this->isRecord($record)
            || ! $this->matchesUser($record, $userUuid)
            || ! hash_equals($record['fingerprint'], $this->fingerprint($record['parameters']))) {
            unset($requests[$requestId]);
            $request->session()->put(self::SESSION_KEY, $requests);

            return null;
        }

        return $record;
    }

    /** @return AuthorizationResumeRecord|null */
    public function consume(Request $request, string $requestId, ?string $userUuid): ?array
    {
        $record = $this->find($request, $requestId, $userUuid);

        if ($record === null) {
            return null;
        }

        $remainingSeconds = $record['expires_at'] - Date::now()->getTimestamp();
        $consumedKey = 'oauth-provider:authorization-resume:consumed:'.hash('sha256', $requestId);

        if (! Cache::add($consumedKey, true, max(1, $remainingSeconds))) {
            return null;
        }

        $requests = $this->pendingRequests($request);
        unset($requests[$requestId]);
        $request->session()->put(self::SESSION_KEY, $requests);

        return $record;
    }

    /** @return array<string, AuthorizationResumeRecord> */
    private function pendingRequests(Request $request): array
    {
        $stored = $request->session()->get(self::SESSION_KEY, []);

        if (! is_array($stored)) {
            $request->session()->put(self::SESSION_KEY, []);

            return [];
        }

        $now = Date::now()->getTimestamp();
        $requests = [];

        foreach ($stored as $requestId => $record) {
            if (! is_string($requestId) || ! $this->isRecord($record) || $record['expires_at'] <= $now) {
                continue;
            }

            $requests[$requestId] = $record;
        }

        $request->session()->put(self::SESSION_KEY, $requests);

        return $requests;
    }

    /** @param array<string, AuthorizationResumeRecord> $requests */
    private function newIdentifier(array $requests): string
    {
        do {
            $requestId = bin2hex(random_bytes(32));
        } while (isset($requests[$requestId]));

        return $requestId;
    }

    /** @param array<string, string> $parameters */
    private function fingerprint(array $parameters): string
    {
        return hash('sha256', json_encode($parameters, JSON_THROW_ON_ERROR));
    }

    /** @param AuthorizationResumeRecord $record */
    private function matchesUser(array $record, ?string $userUuid): bool
    {
        return $record['user_uuid'] === null
            || ($userUuid !== null && hash_equals($record['user_uuid'], $userUuid));
    }

    /**
     * @phpstan-assert-if-true AuthorizationResumeRecord $record
     */
    private function isRecord(mixed $record): bool
    {
        if (! is_array($record)
            || ! array_key_exists('user_uuid', $record)
            || ! array_key_exists('parameters', $record)
            || ! array_key_exists('fingerprint', $record)
            || ! array_key_exists('created_at', $record)
            || ! array_key_exists('expires_at', $record)
            || ($record['user_uuid'] !== null && (! is_string($record['user_uuid']) || $record['user_uuid'] === ''))
            || ! is_array($record['parameters'])
            || ! is_string($record['fingerprint'])
            || preg_match('/\A[0-9a-f]{64}\z/D', $record['fingerprint']) !== 1
            || ! is_int($record['created_at'])
            || ! is_int($record['expires_at'])
            || $record['created_at'] < 1
            || $record['expires_at'] <= $record['created_at']) {
            return false;
        }

        foreach ($record['parameters'] as $name => $value) {
            if (! is_string($name)
                || ! is_string($value)
                || ! in_array($name, self::ALLOWED_PARAMETERS, true)
                || preg_match('//u', $value) !== 1) {
                return false;
            }
        }

        foreach (['response_type', 'client_id', 'state', 'code_challenge', 'code_challenge_method'] as $required) {
            if (($record['parameters'][$required] ?? '') === '') {
                return false;
            }
        }

        return $record['parameters']['response_type'] === 'code'
            && $record['parameters']['code_challenge_method'] === 'S256';
    }
}
