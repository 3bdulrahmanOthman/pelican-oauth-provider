<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Services;

use Illuminate\Support\Str;
use LogicException;
use PanelAuth\OAuthProvider\Services\OAuthContext;
use PHPUnit\Framework\TestCase;

final class OAuthContextTest extends TestCase
{
    public function test_it_carries_authorization_code_metadata_into_token_persistence(): void
    {
        $context = new OAuthContext;

        $familyId = $context->setValidatedAuthorizationCode(42, 'nonce-value');

        self::assertSame(42, $context->authorizationCodeId());
        self::assertSame('nonce-value', $context->authorizationNonce());
        self::assertSame($familyId, $context->requireRefreshFamilyId());
        self::assertTrue(Str::isUuid($familyId));
    }

    public function test_it_carries_initial_authorization_request_metadata(): void
    {
        $context = new OAuthContext;

        $context->setAuthorizationNonce('nonce-value');

        self::assertSame('nonce-value', $context->authorizationNonce());
        self::assertNull($context->authorizationCodeId());
    }

    public function test_it_carries_refresh_rotation_metadata_without_changing_the_family(): void
    {
        $context = new OAuthContext;
        $familyId = '00000000-0000-4000-8000-000000000001';

        $context->setValidatedRefreshToken(7, $familyId);

        self::assertSame(7, $context->refreshTokenId());
        self::assertSame($familyId, $context->requireRefreshFamilyId());
        self::assertNull($context->authorizationCodeId());
    }

    public function test_it_deduplicates_pending_replay_revocations(): void
    {
        $context = new OAuthContext;
        $familyId = '00000000-0000-4000-8000-000000000001';

        $context->queueRefreshFamilyRevocation($familyId);
        $context->queueRefreshFamilyRevocation($familyId);
        $context->queueAuthorizationCodeRevocation(42);
        $context->queueAuthorizationCodeRevocation(42);

        self::assertSame([$familyId], $context->pendingRefreshFamilies());
        self::assertSame([42], $context->pendingAuthorizationCodes());
    }

    public function test_it_requires_a_validated_family_before_token_persistence(): void
    {
        $context = new OAuthContext;

        $this->expectException(LogicException::class);

        $context->requireRefreshFamilyId();
    }

    public function test_reset_clears_all_request_state(): void
    {
        $context = new OAuthContext;
        $context->setValidatedAuthorizationCode(42, 'nonce-value');
        $context->queueAuthorizationCodeRevocation(42);
        $context->queueRefreshFamilyRevocation('00000000-0000-4000-8000-000000000001');

        $context->reset();

        self::assertNull($context->authorizationCodeId());
        self::assertNull($context->refreshTokenId());
        self::assertSame([], $context->pendingAuthorizationCodes());
        self::assertSame([], $context->pendingRefreshFamilies());
    }
}
