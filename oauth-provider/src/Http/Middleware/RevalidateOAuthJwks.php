<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

final class RevalidateOAuthJwks
{
    /** @param Closure(Request): Response $next */
    public function handle(Request $request, Closure $next): Response
    {
        $response = $next($request);

        if (! $response->isSuccessful()) {
            $response->headers->set('Cache-Control', 'no-store, private');

            return $response;
        }

        $response->headers->set('Cache-Control', 'public, no-cache');
        $response->setEtag('"'.hash('sha256', (string) $response->getContent()).'"');
        $response->isNotModified($request);

        return $response;
    }
}
