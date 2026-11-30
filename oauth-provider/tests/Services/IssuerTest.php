<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Services;

use InvalidArgumentException;
use PanelAuth\OAuthProvider\Services\Issuer;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class IssuerTest extends TestCase
{
    #[Test]
    public function it_preserves_an_https_issuer_path_for_endpoint_generation(): void
    {
        $issuer = Issuer::fromString('https://panel.example/identity/v1');

        self::assertSame('https://panel.example/identity/v1', $issuer->uri);
        self::assertSame('/identity/v1', $issuer->path);
        self::assertSame('https://panel.example/identity/v1/oauth/token', $issuer->endpoint('/oauth/token'));
    }

    #[Test]
    public function it_allows_reserved_pelican_names_below_the_issuer_root(): void
    {
        $issuer = Issuer::fromString('https://panel.example/identity/remote');

        self::assertSame('/identity/remote', $issuer->path);
    }

    #[Test]
    #[DataProvider('invalidIssuers')]
    public function it_rejects_unsafe_or_non_compliant_issuers(string $issuer): void
    {
        $this->expectException(InvalidArgumentException::class);

        Issuer::fromString($issuer);
    }

    /** @return array<string, array{string}> */
    public static function invalidIssuers(): array
    {
        return [
            'empty' => [''],
            'http' => ['http://panel.example'],
            'credentials' => ['https://user:pass@panel.example'],
            'query' => ['https://panel.example?tenant=one'],
            'fragment' => ['https://panel.example#fragment'],
            'trailing slash' => ['https://panel.example/'],
            'parent traversal' => ['https://panel.example/identity/../admin'],
            'current traversal' => ['https://panel.example/identity/./oauth'],
            'encoded slash' => ['https://panel.example/identity%2fadmin'],
            'encoded backslash' => ['https://panel.example/identity%5cadmin'],
            'encoded unreserved character' => ['https://panel.example/%41dentity'],
            'encoded path separator alias' => ['https://panel.example/identity%252fadmin'],
            'double slash' => ['https://panel.example/identity//oauth'],
            'control character' => ["https://panel.example/identity\n"],
            'remote CSRF exclusion' => ['https://panel.example/remote'],
            'daemon CSRF exclusion' => ['https://panel.example/daemon/identity'],
            'case-insensitive remote exclusion' => ['https://panel.example/Remote'],
            'encoded remote exclusion' => ['https://panel.example/%72emote'],
            'encoded daemon exclusion' => ['https://panel.example/re%6dote'],
        ];
    }
}
