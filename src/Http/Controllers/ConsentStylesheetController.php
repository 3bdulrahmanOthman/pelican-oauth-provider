<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Http\Controllers;

use Symfony\Component\HttpFoundation\Response;

/**
 * Serves the standalone consent stylesheet.
 *
 * The consent and reauthentication pages are server-rendered outside
 * Pelican's Tailwind bundle and run under `default-src 'none'`, so their
 * only styling source is this single same-origin stylesheet. The file is
 * fixed (no user input selects a path) and the route is guarded by the
 * provider-enabled middleware. Responses are publicly cacheable because
 * the content is static; it contains no secrets or user data.
 */
final class ConsentStylesheetController
{
    public function __invoke(): Response
    {
        // __DIR__ is src/Http/Controllers; the repository root (which is the
        // plugin folder) is three levels up.
        $path = dirname(__DIR__, 3).'/resources/css/consent.css';

        if (! is_file($path)) {
            abort(404);
        }

        $css = file_get_contents($path);

        if ($css === false) {
            abort(404);
        }

        return response($css, 200, [
            'Content-Type' => 'text/css; charset=UTF-8',
            'Cache-Control' => 'public, max-age=3600',
        ]);
    }
}
