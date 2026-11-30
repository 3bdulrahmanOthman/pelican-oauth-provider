<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Models;

use Carbon\Carbon;
use PanelAuth\OAuthProvider\Models\AccessToken;
use PanelAuth\OAuthProvider\Tests\Support\DatabaseTestCase;

final class AccessTokenTest extends DatabaseTestCase
{
    public function test_it_casts_token_metadata_and_hides_the_jti_hash(): void
    {
        $clientId = $this->makeClient()->getKey();
        $userId = $this->insertUser();
        $token = $this->makeAccessToken($clientId, $userId, [
            'authenticated_at' => '2026-11-29 11:59:00',
        ]);

        self::assertSame(['openid'], $token->scopes);
        self::assertInstanceOf(Carbon::class, $token->authenticated_at);
        self::assertInstanceOf(Carbon::class, $token->expires_at);
        self::assertArrayNotHasKey('jti_hash', $token->toArray());
        self::assertStringNotContainsString($token->jti_hash, $token->toJson());
    }

    public function test_it_generates_a_distinct_refresh_family_uuid_when_one_is_not_supplied(): void
    {
        $clientId = $this->makeClient()->getKey();
        $userId = $this->insertUser();
        $attributes = $this->accessTokenAttributes($clientId, $userId);
        unset($attributes['refresh_family_id']);

        $first = AccessToken::create($attributes);

        $attributes['jti'] = str_repeat('d', 63).'1';
        $second = AccessToken::create($attributes);

        $uuidPattern = '/\A[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\z/i';

        self::assertMatchesRegularExpression($uuidPattern, $first->refresh_family_id);
        self::assertMatchesRegularExpression($uuidPattern, $second->refresh_family_id);
        self::assertNotSame($first->refresh_family_id, $second->refresh_family_id);
    }

    public function test_it_treats_the_expiry_boundary_as_expired(): void
    {
        $clientId = $this->makeClient()->getKey();
        $userId = $this->insertUser();
        $token = $this->makeAccessToken($clientId, $userId, [
            'expires_at' => '2026-11-29 12:00:00',
        ]);

        self::assertTrue($token->isExpired());
        self::assertFalse($token->isUsable());
    }

    public function test_it_is_unusable_after_revocation(): void
    {
        $clientId = $this->makeClient()->getKey();
        $userId = $this->insertUser();
        $token = $this->makeAccessToken($clientId, $userId);
        $token->revoked_at = '2026-11-29 11:59:00';
        $token->save();

        self::assertTrue($token->isRevoked());
        self::assertFalse($token->isUsable());
    }

    public function test_it_revokes_a_token_without_moving_the_original_revocation_time(): void
    {
        $clientId = $this->makeClient()->getKey();
        $userId = $this->insertUser();
        $token = $this->makeAccessToken($clientId, $userId);
        $staleToken = $token->newQuery()->findOrFail($token->getKey());

        $token->revoke();

        self::assertSame('2026-11-29 12:00:00', $token->revoked_at?->format('Y-m-d H:i:s'));

        Carbon::setTestNow('2026-11-29 12:05:00');
        $staleToken->revoke();

        self::assertSame('2026-11-29 12:00:00', $staleToken->revoked_at?->format('Y-m-d H:i:s'));
        self::assertSame('2026-11-29 12:00:00', $token->refresh()->revoked_at?->format('Y-m-d H:i:s'));
    }

    public function test_it_scopes_tokens_by_lifecycle_state_and_refresh_family(): void
    {
        $clientId = $this->makeClient()->getKey();
        $userId = $this->insertUser();
        $active = $this->makeAccessToken($clientId, $userId);
        $expired = $this->makeAccessToken($clientId, $userId, [
            'jti' => str_repeat('d', 63).'1',
            'expires_at' => '2026-11-29 12:00:00',
        ]);
        $revoked = $this->makeAccessToken($clientId, $userId, [
            'jti' => str_repeat('d', 63).'2',
        ]);
        $revoked->revoked_at = '2026-11-29 11:59:00';
        $revoked->save();
        $otherFamily = $this->makeAccessToken($clientId, $userId, [
            'jti' => str_repeat('d', 63).'3',
            'refresh_family_id' => '00000000-0000-4000-8000-000000000002',
        ]);

        self::assertSame([$active->getKey(), $otherFamily->getKey()], AccessToken::usable()->orderBy('id')->pluck('id')->all());
        self::assertSame([$expired->getKey()], AccessToken::expired()->pluck('id')->all());
        self::assertSame([$revoked->getKey()], AccessToken::revoked()->pluck('id')->all());
        self::assertSame(
            [$active->getKey(), $expired->getKey(), $revoked->getKey()],
            AccessToken::inRefreshFamily('00000000-0000-4000-8000-000000000001')->orderBy('id')->pluck('id')->all(),
        );
    }
}
