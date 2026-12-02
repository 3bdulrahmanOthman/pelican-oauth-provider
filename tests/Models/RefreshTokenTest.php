<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Models;

use Carbon\Carbon;
use PanelAuth\OAuthProvider\Models\RefreshToken;
use PanelAuth\OAuthProvider\Tests\Support\DatabaseTestCase;

final class RefreshTokenTest extends DatabaseTestCase
{
    public function test_it_casts_token_metadata_and_hides_the_token_hash(): void
    {
        $clientId = $this->makeClient()->getKey();
        $userId = $this->insertUser();
        $token = $this->makeRefreshToken($clientId, $userId);

        self::assertSame(['openid'], $token->scopes);
        self::assertInstanceOf(Carbon::class, $token->expires_at);
        self::assertArrayNotHasKey('token_hash', $token->toArray());
        self::assertStringNotContainsString($token->token_hash, $token->toJson());
    }

    public function test_it_generates_a_distinct_refresh_family_uuid_when_one_is_not_supplied(): void
    {
        $clientId = $this->makeClient()->getKey();
        $userId = $this->insertUser();
        $attributes = $this->refreshTokenAttributes($clientId, $userId);
        unset($attributes['refresh_family_id']);

        $first = RefreshToken::create($attributes);

        $attributes['token'] = str_repeat('e', 63).'1';
        $second = RefreshToken::create($attributes);

        $uuidPattern = '/\A[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\z/i';

        self::assertMatchesRegularExpression($uuidPattern, $first->refresh_family_id);
        self::assertMatchesRegularExpression($uuidPattern, $second->refresh_family_id);
        self::assertNotSame($first->refresh_family_id, $second->refresh_family_id);
    }

    public function test_it_treats_the_expiry_boundary_as_expired(): void
    {
        $clientId = $this->makeClient()->getKey();
        $userId = $this->insertUser();
        $token = $this->makeRefreshToken($clientId, $userId, [
            'expires_at' => '2026-11-29 12:00:00',
        ]);

        self::assertTrue($token->isExpired());
        self::assertFalse($token->isUsable());
    }

    public function test_it_is_unusable_after_revocation(): void
    {
        $clientId = $this->makeClient()->getKey();
        $userId = $this->insertUser();
        $token = $this->makeRefreshToken($clientId, $userId);
        $token->revoked_at = '2026-11-29 11:59:00';
        $token->save();

        self::assertTrue($token->isRevoked());
        self::assertFalse($token->isUsable());
    }

    public function test_it_is_unusable_after_rotation(): void
    {
        $clientId = $this->makeClient()->getKey();
        $userId = $this->insertUser();
        $token = $this->makeRefreshToken($clientId, $userId);
        $token->rotated_at = '2026-11-29 11:59:30';
        $token->save();

        self::assertTrue($token->isRotated());
        self::assertFalse($token->isUsable());
    }

    public function test_it_revokes_a_token_without_moving_the_original_revocation_time(): void
    {
        $clientId = $this->makeClient()->getKey();
        $userId = $this->insertUser();
        $token = $this->makeRefreshToken($clientId, $userId);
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
        $active = $this->makeRefreshToken($clientId, $userId);
        $expired = $this->makeRefreshToken($clientId, $userId, [
            'token' => str_repeat('e', 63).'1',
            'expires_at' => '2026-11-29 12:00:00',
        ]);
        $revoked = $this->makeRefreshToken($clientId, $userId, [
            'token' => str_repeat('e', 63).'2',
        ]);
        $revoked->revoked_at = '2026-11-29 11:59:00';
        $revoked->save();
        $rotated = $this->makeRefreshToken($clientId, $userId, [
            'token' => str_repeat('e', 63).'3',
        ]);
        $rotated->rotated_at = '2026-11-29 11:59:30';
        $rotated->save();
        $otherFamily = $this->makeRefreshToken($clientId, $userId, [
            'token' => str_repeat('e', 63).'4',
            'refresh_family_id' => '00000000-0000-4000-8000-000000000002',
        ]);

        self::assertSame([$active->getKey(), $otherFamily->getKey()], RefreshToken::usable()->orderBy('id')->pluck('id')->all());
        self::assertSame([$expired->getKey()], RefreshToken::expired()->pluck('id')->all());
        self::assertSame([$revoked->getKey()], RefreshToken::revoked()->pluck('id')->all());
        self::assertSame([$rotated->getKey()], RefreshToken::rotated()->pluck('id')->all());
        self::assertSame(
            [$active->getKey(), $expired->getKey(), $revoked->getKey(), $rotated->getKey()],
            RefreshToken::inRefreshFamily('00000000-0000-4000-8000-000000000001')->orderBy('id')->pluck('id')->all(),
        );
    }
}
