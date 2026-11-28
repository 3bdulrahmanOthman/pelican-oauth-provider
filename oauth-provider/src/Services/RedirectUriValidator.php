<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Services;

use PanelAuth\OAuthProvider\Exceptions\InvalidRedirectUriException;

final class RedirectUriValidator
{
    private const MAX_LENGTH = 2048;

    public function validateRegistration(string $redirectUri, bool $allowLoopbackHttp = false): void
    {
        if ($redirectUri === '' || strlen($redirectUri) > self::MAX_LENGTH) {
            throw new InvalidRedirectUriException;
        }

        if (preg_match('/[\x00-\x20\x7F]/', $redirectUri) === 1
            || preg_match('/%(?![0-9A-Fa-f]{2})/', $redirectUri) === 1
            || preg_match('/%(?:0[0-9A-F]|1[0-9A-F]|7F|5C)/i', $redirectUri) === 1
            || str_contains($redirectUri, '\\')) {
            throw new InvalidRedirectUriException;
        }

        $parts = parse_url($redirectUri);

        if ($parts === false
            || ! isset($parts['scheme'], $parts['host'])
            || $parts['host'] === ''
            || array_key_exists('user', $parts)
            || array_key_exists('pass', $parts)
            || array_key_exists('fragment', $parts)) {
            throw new InvalidRedirectUriException;
        }

        if (isset($parts['port']) && $parts['port'] < 1) {
            throw new InvalidRedirectUriException;
        }

        $scheme = strtolower($parts['scheme']);

        if ($scheme === 'https') {
            return;
        }

        if ($scheme === 'http' && $allowLoopbackHttp && $this->isLoopbackHost($parts['host'])) {
            return;
        }

        throw new InvalidRedirectUriException;
    }

    public function isExactMatch(string $registeredRedirectUri, string $requestedRedirectUri): bool
    {
        return hash_equals($registeredRedirectUri, $requestedRedirectUri);
    }

    private function isLoopbackHost(string $host): bool
    {
        if (strcasecmp($host, 'localhost') === 0 || $host === '::1' || $host === '[::1]') {
            return true;
        }

        $ipv4Address = filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4);

        return $ipv4Address !== false && str_starts_with($ipv4Address, '127.');
    }
}
