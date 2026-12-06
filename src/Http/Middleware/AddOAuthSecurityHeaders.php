<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use League\OAuth2\Server\RequestTypes\AuthorizationRequestInterface;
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
        $response->headers->set('Content-Security-Policy', $this->contentSecurityPolicy($request));

        return $response;
    }

    /**
     * Browsers enforce `form-action` across the entire redirect chain of a
     * form submission, so the consent document must allow the validated
     * redirect origin or the post-consent redirect to the client is blocked.
     * Only the exact origin of the already-validated redirect URI is added;
     * everything else stays restricted to 'self'.
     *
     * `style-src 'self'` permits exactly one same-origin stylesheet for the
     * server-rendered consent and reauthentication pages. Inline styles
     * remain blocked; scripts and all other resources stay disabled by
     * `default-src 'none'`.
     */
    private function contentSecurityPolicy(Request $request): string
    {
        $formAction = "'self'";
        $authorization = $request->attributes->get(PrepareOAuthAuthorization::AUTHORIZATION_ATTRIBUTE);

        if ($authorization instanceof AuthorizationRequestInterface) {
            $origin = $this->redirectOrigin($authorization->getRedirectUri());

            if ($origin !== null) {
                $formAction .= ' '.$origin;
            }
        }

        return "default-src 'none'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action ".$formAction;
    }

    /** Fail-closed origin extraction from an already-validated redirect URI. */
    private function redirectOrigin(?string $redirectUri): ?string
    {
        if ($redirectUri === null || $redirectUri === '') {
            return null;
        }

        $parts = parse_url($redirectUri);

        if ($parts === false
            || ! isset($parts['scheme'], $parts['host'])
            || ! in_array(strtolower($parts['scheme']), ['https', 'http'], true)
            || $parts['host'] === ''
            || isset($parts['user']) || isset($parts['pass'])) {
            return null;
        }

        // parse_url accepts directive-terminating characters (;, comma,
        // quotes, spaces) in a host and registration does not reject them,
        // so only well-formed hostnames or bracketed IPv6 literals may be
        // interpolated into the CSP header.
        if (preg_match('/\A(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)\z/', $parts['host']) !== 1) {
            return null;
        }

        // parse_url types port as int<1, 65535>, so no extra range check is
        // needed here; registration already rejects port < 1.
        $origin = strtolower($parts['scheme']).'://'.strtolower($parts['host']);

        if (isset($parts['port'])) {
            $origin .= ':'.$parts['port'];
        }

        return $origin;
    }
}
