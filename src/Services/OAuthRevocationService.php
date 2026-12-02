<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Services;

use Defuse\Crypto\Crypto;
use Defuse\Crypto\Exception\BadFormatException;
use Defuse\Crypto\Exception\WrongKeyOrModifiedCiphertextException;
use Illuminate\Support\Facades\DB;
use JsonException;
use LogicException;
use PanelAuth\OAuthProvider\Exceptions\InvalidJwtException;
use PanelAuth\OAuthProvider\Models\AccessToken;
use PanelAuth\OAuthProvider\Models\OAuthClient;
use PanelAuth\OAuthProvider\Models\RefreshToken;

final class OAuthRevocationService
{
    private const MAX_IDENTIFIER_LENGTH = 255;

    public function __construct(
        private readonly JwtTokenService $jwtTokens,
        private readonly LeaguePayloadKey $payloadKey,
        private readonly TokenFamilyService $tokenFamilies,
        private readonly OAuthReplayRevocationService $replayRevocations,
    ) {}

    public function revoke(string $token, string $clientId): void
    {
        if ($this->revokeAccessToken($token, $clientId) || $this->revokeRefreshToken($token, $clientId)) {
            return;
        }
    }

    private function revokeAccessToken(string $token, string $clientId): bool
    {
        try {
            $validated = $this->jwtTokens->validateAccessToken($token);
        } catch (InvalidJwtException) {
            return false;
        }

        if (! hash_equals($validated->clientId, $clientId)) {
            return true;
        }

        $client = OAuthClient::query()->where('client_id', $clientId)->firstOrFail();

        AccessToken::query()
            ->where('client_id', $client->id)
            ->where('jti_hash', hash('sha256', $validated->jti))
            ->whereNull('revoked_at')
            ->update(['revoked_at' => now()]);

        return true;
    }

    private function revokeRefreshToken(string $token, string $clientId): bool
    {
        $payload = $this->decodeRefreshToken($token);

        if ($payload === null) {
            return false;
        }

        if (! hash_equals($payload['client_id'], $clientId)) {
            return true;
        }

        $client = OAuthClient::query()->where('client_id', $clientId)->first();
        $metadata = $client === null
            ? null
            : RefreshToken::query()
                ->where('client_id', $client->id)
                ->where('token_hash', hash('sha256', $payload['refresh_token_id']))
                ->first();

        if ($metadata === null) {
            return false;
        }

        $revoked = DB::transaction(function () use ($metadata, $payload, $client): bool {
            $family = $this->tokenFamilies->lock($metadata->refresh_family_id);

            if ($family === null
                || $family->client_id !== $metadata->client_id
                || $family->user_id !== $metadata->user_id) {
                throw new LogicException('The refresh token family ownership does not match the token.');
            }

            $query = RefreshToken::query()
                ->where('client_id', $client->id)
                ->where('token_hash', hash('sha256', $payload['refresh_token_id']));
            $query->getQuery()->lockForUpdate();
            $refreshToken = $query->first();

            if ($refreshToken === null
                || $refreshToken->refresh_family_id !== $family->refresh_family_id
                || $refreshToken->client_id !== $family->client_id
                || $refreshToken->user_id !== $family->user_id) {
                throw new LogicException('The refresh token ownership does not match its family.');
            }

            $userUuid = DB::table('users')->where('id', $refreshToken->user_id)->value('uuid');

            if (! is_string($userUuid) || ! hash_equals($payload['user_id'], $userUuid)) {
                throw new LogicException('The refresh token subject does not match its user.');
            }

            $this->replayRevocations->revokePending([$family->refresh_family_id], []);

            return true;
        });

        return $revoked === true;
    }

    /** @return array{client_id:string,refresh_token_id:string,user_id:string}|null */
    private function decodeRefreshToken(string $token): ?array
    {
        try {
            $plaintext = Crypto::decrypt($token, $this->payloadKey->key());
            $payload = json_decode($plaintext, true, 8, JSON_THROW_ON_ERROR);
        } catch (BadFormatException|WrongKeyOrModifiedCiphertextException|JsonException) {
            return null;
        }

        if (! is_array($payload)) {
            return null;
        }

        foreach (['client_id', 'refresh_token_id', 'user_id'] as $field) {
            if (! isset($payload[$field])
                || ! is_string($payload[$field])
                || $payload[$field] === ''
                || strlen($payload[$field]) > self::MAX_IDENTIFIER_LENGTH) {
                return null;
            }
        }

        return [
            'client_id' => $payload['client_id'],
            'refresh_token_id' => $payload['refresh_token_id'],
            'user_id' => $payload['user_id'],
        ];
    }
}
