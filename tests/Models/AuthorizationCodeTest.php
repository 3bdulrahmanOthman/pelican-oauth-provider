<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Models;

use Carbon\Carbon;
use PanelAuth\OAuthProvider\Models\AuthorizationCode;
use PanelAuth\OAuthProvider\Tests\Support\DatabaseTestCase;

final class AuthorizationCodeTest extends DatabaseTestCase
{
    public function test_it_casts_authorization_metadata_and_hides_the_code_hash(): void
    {
        $clientId = $this->makeClient()->getKey();
        $userId = $this->insertUser();
        $code = $this->makeAuthorizationCode($clientId, $userId, [
            'authenticated_at' => '2026-11-29 11:59:00',
        ]);

        self::assertSame(['openid'], $code->scopes);
        self::assertInstanceOf(Carbon::class, $code->authenticated_at);
        self::assertInstanceOf(Carbon::class, $code->expires_at);
        self::assertArrayNotHasKey('code_hash', $code->toArray());
        self::assertStringNotContainsString($code->code_hash, $code->toJson());
    }

    public function test_it_treats_the_expiry_boundary_as_expired(): void
    {
        $clientId = $this->makeClient()->getKey();
        $userId = $this->insertUser();
        $code = $this->makeAuthorizationCode($clientId, $userId, [
            'expires_at' => '2026-11-29 12:00:00',
        ]);

        self::assertTrue($code->isExpired());
        self::assertFalse($code->isUsable());
    }

    public function test_it_is_unusable_after_revocation(): void
    {
        $clientId = $this->makeClient()->getKey();
        $userId = $this->insertUser();
        $code = $this->makeAuthorizationCode($clientId, $userId);
        $code->revoked_at = '2026-11-29 11:59:00';
        $code->save();

        self::assertTrue($code->isRevoked());
        self::assertFalse($code->isUsable());
    }

    public function test_it_is_unusable_after_consumption(): void
    {
        $clientId = $this->makeClient()->getKey();
        $userId = $this->insertUser();
        $code = $this->makeAuthorizationCode($clientId, $userId);
        $code->consumed_at = '2026-11-29 11:59:30';
        $code->save();

        self::assertTrue($code->isConsumed());
        self::assertFalse($code->isUsable());
    }

    public function test_it_revokes_a_code_without_moving_the_original_revocation_time(): void
    {
        $clientId = $this->makeClient()->getKey();
        $userId = $this->insertUser();
        $code = $this->makeAuthorizationCode($clientId, $userId);
        $staleCode = $code->newQuery()->findOrFail($code->getKey());

        $code->revoke();

        self::assertSame('2026-11-29 12:00:00', $code->revoked_at?->format('Y-m-d H:i:s'));

        Carbon::setTestNow('2026-11-29 12:05:00');
        $staleCode->revoke();

        self::assertSame('2026-11-29 12:00:00', $staleCode->revoked_at?->format('Y-m-d H:i:s'));
        self::assertSame('2026-11-29 12:00:00', $code->refresh()->revoked_at?->format('Y-m-d H:i:s'));
    }

    public function test_it_scopes_codes_by_lifecycle_state(): void
    {
        $clientId = $this->makeClient()->getKey();
        $userId = $this->insertUser();
        $active = $this->makeAuthorizationCode($clientId, $userId);
        $expired = $this->makeAuthorizationCode($clientId, $userId, [
            'code' => str_repeat('c', 63).'1',
            'expires_at' => '2026-11-29 12:00:00',
        ]);
        $revoked = $this->makeAuthorizationCode($clientId, $userId, [
            'code' => str_repeat('c', 63).'2',
        ]);
        $revoked->revoked_at = '2026-11-29 11:59:00';
        $revoked->save();
        $consumed = $this->makeAuthorizationCode($clientId, $userId, [
            'code' => str_repeat('c', 63).'3',
        ]);
        $consumed->consumed_at = '2026-11-29 11:59:30';
        $consumed->save();

        self::assertSame([$active->getKey()], AuthorizationCode::usable()->pluck('id')->all());
        self::assertSame([$expired->getKey()], AuthorizationCode::expired()->pluck('id')->all());
        self::assertSame([$revoked->getKey()], AuthorizationCode::revoked()->pluck('id')->all());
        self::assertSame([$consumed->getKey()], AuthorizationCode::consumed()->pluck('id')->all());
    }
}
