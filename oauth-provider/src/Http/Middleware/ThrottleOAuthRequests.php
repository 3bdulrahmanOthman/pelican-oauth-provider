<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Routing\Middleware\ThrottleRequests;
use Symfony\Component\HttpFoundation\Response;

final class ThrottleOAuthRequests
{
    public function __construct(private readonly ThrottleRequests $throttle) {}

    /** @param Closure(Request): Response $next */
    public function handle(Request $request, Closure $next, string $limiter): Response
    {
        // Composition keeps this limiter ahead of Laravel's priority-sorted session middleware.
        return $this->throttle->handle($request, $next, $limiter);
    }
}
