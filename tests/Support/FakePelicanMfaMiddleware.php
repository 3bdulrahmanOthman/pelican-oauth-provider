<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Support;

use Closure;
use Illuminate\Http\Request;

final class FakePelicanMfaMiddleware
{
    public static bool $enabled = false;

    public function handle(Request $request, Closure $next): mixed
    {
        if (! self::$enabled || $request->user() === null || $request->routeIs('*auth.*')) {
            return $next($request);
        }

        return redirect(route('test.mfa-required'));
    }
}
