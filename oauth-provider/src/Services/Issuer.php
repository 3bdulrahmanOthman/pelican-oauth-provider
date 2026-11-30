<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Services;

use InvalidArgumentException;

final readonly class Issuer
{
    private function __construct(public string $uri, public string $path) {}

    public static function fromString(mixed $uri): self
    {
        if (! is_string($uri) || $uri === '' || str_ends_with($uri, '/') || preg_match('/[\x00-\x20\x7F]/', $uri) === 1) {
            throw new InvalidArgumentException('The OAuth provider issuer is invalid.');
        }

        $parts = parse_url($uri);

        if ($parts === false
            || ($parts['scheme'] ?? null) !== 'https'
            || ! isset($parts['host'])
            || isset($parts['user'])
            || isset($parts['pass'])
            || isset($parts['query'])
            || isset($parts['fragment'])
            || filter_var($uri, FILTER_VALIDATE_URL) === false) {
            throw new InvalidArgumentException('The OAuth provider issuer must be an HTTPS URL without credentials, query, or fragment.');
        }

        $path = $parts['path'] ?? '';

        if ($path !== ''
            && (preg_match("/\A(?:\/[A-Za-z0-9._~!$&'()*+,;=:@%-]*)+\z/", $path) !== 1
                || str_contains($path, '%')
                || preg_match('/%(?:2f|5c|00)/i', $path) === 1
                || preg_match('/(?:^|\/)\.{1,2}(?:\/|$)/', $path) === 1
                || str_contains($path, '//'))) {
            throw new InvalidArgumentException('The OAuth provider issuer path is invalid.');
        }

        $firstSegment = $path === '' ? '' : strtolower(rawurldecode(explode('/', ltrim($path, '/'), 2)[0]));

        if (in_array($firstSegment, ['remote', 'daemon'], true)) {
            throw new InvalidArgumentException('The OAuth provider issuer path uses a reserved Pelican prefix.');
        }

        return new self($uri, $path);
    }

    public function endpoint(string $path): string
    {
        return $this->uri.$path;
    }
}
