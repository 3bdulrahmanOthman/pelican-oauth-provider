<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use PanelAuth\OAuthProvider\Http\OAuthExceptionRenderer;
use Symfony\Component\HttpFoundation\Response;
use Throwable;

final class PreventOAuthResponseCaching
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

        $response->headers->set('Cache-Control', 'no-store, private');
        $response->headers->set('Pragma', 'no-cache');
        $response->headers->set('Expires', '0');

        return $response;
    }
}
