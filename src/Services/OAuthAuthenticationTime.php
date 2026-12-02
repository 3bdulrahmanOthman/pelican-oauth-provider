<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Services;

use Illuminate\Auth\Events\CurrentDeviceLogout;
use Illuminate\Auth\Events\Login;
use Illuminate\Auth\Events\Logout;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Support\Facades\Date;

final class OAuthAuthenticationTime
{
    private const SESSION_KEY = 'oauth-provider.auth_time';

    public function login(Login $event): void
    {
        if ($event->guard !== 'web' || ! app()->bound('session.store')) {
            return;
        }

        $identifier = $event->user->getAuthIdentifier();

        if (! is_scalar($identifier) || (string) $identifier === '') {
            return;
        }

        session()->put(self::SESSION_KEY, [
            'user_id' => (string) $identifier,
            'timestamp' => Date::now()->getTimestamp(),
        ]);
    }

    public function logout(Logout $event): void
    {
        if ($event->guard === 'web' && app()->bound('session.store')) {
            session()->forget(self::SESSION_KEY);
        }
    }

    public function currentDeviceLogout(CurrentDeviceLogout $event): void
    {
        if ($event->guard === 'web' && app()->bound('session.store')) {
            session()->forget(self::SESSION_KEY);
        }
    }

    public function forUser(Authenticatable $user): ?int
    {
        if (! app()->bound('session.store')) {
            return null;
        }

        $identifier = $user->getAuthIdentifier();
        $record = session()->get(self::SESSION_KEY);

        if (! is_scalar($identifier)
            || ! is_array($record)
            || ($record['user_id'] ?? null) !== (string) $identifier
            || ! is_int($record['timestamp'] ?? null)
            || $record['timestamp'] < 1) {
            return null;
        }

        return $record['timestamp'];
    }
}
