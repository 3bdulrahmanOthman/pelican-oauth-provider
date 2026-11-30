<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Services;

use Carbon\Carbon;
use Illuminate\Auth\Events\CurrentDeviceLogout;
use Illuminate\Auth\Events\Login;
use Illuminate\Auth\Events\Logout;
use PanelAuth\OAuthProvider\Services\OAuthAuthenticationTime;
use PanelAuth\OAuthProvider\Tests\Http\HttpTestCase;
use PHPUnit\Framework\Attributes\Test;

final class OAuthAuthenticationTimeTest extends HttpTestCase
{
    #[Test]
    public function it_records_web_login_time_for_the_authenticated_user(): void
    {
        $user = $this->createUser();
        Carbon::setTestNow('2026-11-29 12:00:00');

        event(new Login('web', $user, false));

        self::assertSame(
            Carbon::parse('2026-11-29 12:00:00')->getTimestamp(),
            $this->app->make(OAuthAuthenticationTime::class)->forUser($user),
        );
    }

    #[Test]
    public function it_does_not_expose_one_users_login_time_to_another_user(): void
    {
        $user = $this->createUser();
        $otherUser = $this->createUser();
        event(new Login('web', $user, false));

        self::assertNull($this->app->make(OAuthAuthenticationTime::class)->forUser($otherUser));
    }

    #[Test]
    public function it_clears_web_login_time_on_current_device_logout(): void
    {
        $user = $this->createUser();
        $service = $this->app->make(OAuthAuthenticationTime::class);
        event(new Login('web', $user, false));
        self::assertNotNull($service->forUser($user));

        event(new CurrentDeviceLogout('web', $user));

        self::assertNull($service->forUser($user));
    }

    #[Test]
    public function it_clears_web_login_time_on_full_logout(): void
    {
        $user = $this->createUser();
        $service = $this->app->make(OAuthAuthenticationTime::class);
        event(new Login('web', $user, false));
        self::assertNotNull($service->forUser($user));

        event(new Logout('web', $user));

        self::assertNull($service->forUser($user));
    }

    #[Test]
    public function it_ignores_login_events_from_other_guards(): void
    {
        $user = $this->createUser();
        event(new Login('api', $user, false));

        self::assertNull($this->app->make(OAuthAuthenticationTime::class)->forUser($user));
    }
}
