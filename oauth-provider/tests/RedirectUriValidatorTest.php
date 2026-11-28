<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests;

use InvalidArgumentException;
use PanelAuth\OAuthProvider\Exceptions\InvalidRedirectUriException;
use PanelAuth\OAuthProvider\Services\RedirectUriValidator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class RedirectUriValidatorTest extends TestCase
{
    #[DataProvider('validHttpsUris')]
    public function test_it_accepts_valid_https_registrations(string $redirectUri): void
    {
        $validator = new RedirectUriValidator;

        $validator->validateRegistration($redirectUri);

        self::assertTrue(true);
    }

    public static function validHttpsUris(): array
    {
        return [
            'simple callback' => ['https://client.example/callback'],
            'path and query' => ['https://client.example/oauth/callback?tenant=one&mode=test'],
            'explicit port' => ['https://client.example:8443/callback'],
            'loopback over https' => ['https://localhost/callback'],
        ];
    }

    #[DataProvider('loopbackHttpUris')]
    public function test_it_accepts_loopback_http_only_when_explicitly_enabled(string $redirectUri): void
    {
        $validator = new RedirectUriValidator;

        $validator->validateRegistration($redirectUri, true);

        self::assertTrue(true);
    }

    public static function loopbackHttpUris(): array
    {
        return [
            'localhost' => ['http://localhost:8000/callback'],
            'ipv4 loopback' => ['http://127.0.0.1/callback'],
            'ipv4 loopback range' => ['http://127.0.0.42:3000/callback'],
            'ipv6 loopback' => ['http://[::1]:8080/callback'],
        ];
    }

    #[DataProvider('invalidRedirectUris')]
    public function test_it_rejects_unsafe_or_malformed_registrations(string $redirectUri): void
    {
        $validator = new RedirectUriValidator;

        $this->expectException(InvalidRedirectUriException::class);

        $validator->validateRegistration($redirectUri, true);
    }

    public static function invalidRedirectUris(): array
    {
        return [
            'empty' => [''],
            'relative' => ['/callback'],
            'missing host' => ['https:///callback'],
            'unsupported scheme' => ['javascript:alert(1)'],
            'ftp scheme' => ['ftp://client.example/callback'],
            'non-loopback http' => ['http://client.example/callback'],
            'localhost suffix' => ['http://localhost.example/callback'],
            'userinfo' => ['https://user:password@client.example/callback'],
            'empty userinfo' => ['https://@client.example/callback'],
            'fragment' => ['https://client.example/callback#access_token=value'],
            'raw newline' => ["https://client.example/callback\n"],
            'raw tab' => ["https://client.example/callback\t"],
            'raw space' => ['https://client.example/callback path'],
            'encoded newline' => ['https://client.example/callback%0A'],
            'encoded null' => ['https://client.example/callback%00'],
            'encoded delete' => ['https://client.example/callback%7F'],
            'backslash' => ['https://client.example\\callback'],
            'encoded backslash' => ['https://client.example/callback%5C'],
            'incomplete percent escape' => ['https://client.example/callback%'],
            'short percent escape' => ['https://client.example/callback%2'],
            'non hexadecimal percent escape' => ['https://client.example/callback%GG'],
            'invalid port' => ['https://client.example:99999/callback'],
            'zero port' => ['https://client.example:0/callback'],
            'oversized' => ['https://client.example/'.str_repeat('a', 2048)],
        ];
    }

    public function test_it_requires_opt_in_for_loopback_http(): void
    {
        $validator = new RedirectUriValidator;

        $this->expectException(InvalidArgumentException::class);

        $validator->validateRegistration('http://127.0.0.1/callback');
    }

    public function test_it_matches_only_the_exact_registered_string(): void
    {
        $validator = new RedirectUriValidator;
        $registered = 'https://client.example:8443/callback?tenant=one';

        self::assertTrue($validator->isExactMatch($registered, $registered));
        self::assertFalse($validator->isExactMatch($registered, 'https://client.example:8443/callback?tenant=two'));
        self::assertFalse($validator->isExactMatch($registered, 'https://client.example/callback?tenant=one'));
        self::assertFalse($validator->isExactMatch($registered, 'http://client.example:8443/callback?tenant=one'));
        self::assertFalse($validator->isExactMatch($registered, 'https://CLIENT.example:8443/callback?tenant=one'));
        self::assertFalse($validator->isExactMatch($registered, 'https://client.example:8443/Callback?tenant=one'));
    }
}
