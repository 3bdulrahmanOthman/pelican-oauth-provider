<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

final class EnsureOAuthProviderEnabled
{
    /** @param Closure(Request): Response $next */
    public function handle(Request $request, Closure $next): Response
    {
        if (config('oauth-provider.enabled') !== true) {
            abort(404);
        }

        return $next($request);
    }
}
