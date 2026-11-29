<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Grant;

use DateInterval;
use DateTimeImmutable;
use League\OAuth2\Server\Grant\AbstractGrant;
use PanelAuth\OAuthProvider\Grant\SecureAuthCodeGrant;
use PanelAuth\OAuthProvider\Grant\SecureRefreshTokenGrant;
use PanelAuth\OAuthProvider\Repositories\AuthCodeRepository;
use PanelAuth\OAuthProvider\Repositories\RefreshTokenRepository;
use PanelAuth\OAuthProvider\Services\OAuthContext;
use PanelAuth\OAuthProvider\Services\PkceValidator;
use PanelAuth\OAuthProvider\Services\RedirectUriValidator;
use PanelAuth\OAuthProvider\Services\TokenFamilyService;
use PHPUnit\Framework\TestCase;
use ReflectionProperty;

final class RefreshTokenLifetimeTest extends TestCase
{
    public function test_authorization_code_grants_expire_refresh_tokens_after_thirty_calendar_days(): void
    {
        $context = new OAuthContext;
        $grant = new SecureAuthCodeGrant(
            new AuthCodeRepository($context),
            new RefreshTokenRepository($context, new TokenFamilyService),
            new DateInterval('PT60S'),
            new RedirectUriValidator,
            new PkceValidator,
        );

        self::assertSame('2026-03-02 12:00:00', $this->expiryFromCalendarBoundary($grant)->format('Y-m-d H:i:s'));
    }

    public function test_refresh_grants_expire_refresh_tokens_after_thirty_calendar_days(): void
    {
        $grant = new SecureRefreshTokenGrant(new RefreshTokenRepository(new OAuthContext, new TokenFamilyService));

        self::assertSame('2026-03-02 12:00:00', $this->expiryFromCalendarBoundary($grant)->format('Y-m-d H:i:s'));
    }

    private function expiryFromCalendarBoundary(AbstractGrant $grant): DateTimeImmutable
    {
        $property = new ReflectionProperty(AbstractGrant::class, 'refreshTokenTTL');
        $interval = $property->getValue($grant);
        self::assertInstanceOf(DateInterval::class, $interval);

        return (new DateTimeImmutable('2026-01-31 12:00:00'))->add($interval);
    }
}
