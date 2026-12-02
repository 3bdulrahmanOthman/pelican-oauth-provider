<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

final class CacheOAuthPublicMetadata
{
    /** @param Closure(Request): Response $next */
    public function handle(Request $request, Closure $next): Response
    {
        $response = $next($request);
        if ($response->isSuccessful()) {
            $seconds = config('oauth-provider.metadata_cache_seconds', 300);

            if (is_int($seconds) && $seconds > 0) {
                $response->headers->set('Cache-Control', 'public, max-age='.$seconds);
            }
        } else {
            $response->headers->set('Cache-Control', 'no-store, private');
        }

        return $response;
    }
}
