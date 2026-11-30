<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use PanelAuth\OAuthProvider\Http\OAuthExceptionRenderer;
use Symfony\Component\HttpFoundation\Response;
use Throwable;

final class AddOAuthSecurityHeaders
{
    public function __construct(private readonly OAuthExceptionRenderer $exceptions) {}

    /** @param Closure(Request): Response $next */
    public function handle(Request $request, Closure $next): Response
    {
        try {
            $response = $next($request);
        } catch (Throwable $exception) {
            $response = $this->exceptions->render($request, $exception);
        }

        $response->headers->set('X-Content-Type-Options', 'nosniff');
        $response->headers->set('X-Frame-Options', 'DENY');
        $response->headers->set('Referrer-Policy', 'no-referrer');
        $response->headers->set('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");

        return $response;
    }
}
