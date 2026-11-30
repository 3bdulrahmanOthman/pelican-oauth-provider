<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

final class PreserveOAuthParameters
{
    public const STATE_ATTRIBUTE = 'oauth-provider.state';

    public const NONCE_ATTRIBUTE = 'oauth-provider.nonce';

    /** @param Closure(Request): Response $next */
    public function handle(Request $request, Closure $next): Response
    {
        $encoded = $request->isMethod('POST')
            ? (string) $request->getContent()
            : $request->server->get('QUERY_STRING');
        $rawParameters = [];

        if (is_string($encoded) && $encoded !== '') {
            /** @var array<string, mixed> $parameters */
            $parameters = [];
            parse_str($encoded, $parameters);
            $rawParameters = array_intersect_key($parameters, array_flip(['state', 'nonce']));
        }

        $request->attributes->set(self::STATE_ATTRIBUTE, $rawParameters['state'] ?? null);
        $request->attributes->set(self::NONCE_ATTRIBUTE, $rawParameters['nonce'] ?? null);

        return $next($request);
    }
}
