<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests;

use PanelAuth\OAuthProvider\Exceptions\InvalidScopeException;
use PanelAuth\OAuthProvider\Services\ScopeRegistry;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ScopeRegistryTest extends TestCase
{
    public function test_it_parses_all_supported_scopes(): void
    {
        $registry = new ScopeRegistry;

        self::assertSame(['openid', 'profile', 'email'], $registry->parse('openid profile email'));
    }

    public function test_it_preserves_order_and_removes_duplicates(): void
    {
        $registry = new ScopeRegistry;

        self::assertSame(['email', 'openid'], $registry->parse('email openid email'));
    }

    #[DataProvider('malformedScopes')]
    public function test_it_rejects_malformed_scopes(string $scope): void
    {
        $registry = new ScopeRegistry;

        $this->expectException(InvalidScopeException::class);

        $registry->parse($scope);
    }

    public static function malformedScopes(): array
    {
        return [
            'empty' => [''],
            'leading space' => [' openid'],
            'trailing space' => ['openid '],
            'repeated space' => ['openid  profile'],
            'tab delimiter' => ["openid\tprofile"],
            'newline delimiter' => ["openid\nprofile"],
            'unsupported scope' => ['openid admin'],
            'case sensitive' => ['OpenID'],
            'quote character' => ['openid "profile"'],
            'backslash character' => ['openid \\profile'],
            'oversized' => ['openid '.str_repeat('a', 1024)],
        ];
    }

    public function test_it_allows_requested_scopes_within_the_client_allowlist(): void
    {
        $registry = new ScopeRegistry;

        $registry->assertRequestedScopesAllowed(
            ['openid', 'email'],
            ['openid', 'profile', 'email'],
        );

        self::assertTrue(true);
    }

    public function test_it_rejects_scopes_outside_the_client_allowlist(): void
    {
        $registry = new ScopeRegistry;

        $this->expectException(InvalidScopeException::class);

        $registry->assertRequestedScopesAllowed(['profile'], ['openid']);
    }

    #[DataProvider('invalidScopeLists')]
    public function test_it_rejects_malformed_stored_and_requested_scope_lists(array $scopes): void
    {
        $registry = new ScopeRegistry;

        $this->expectException(InvalidScopeException::class);

        $registry->assertRequestedScopesAllowed(['openid'], $scopes);
    }

    public static function invalidScopeLists(): array
    {
        return [
            'unknown configured scope' => [['openid', 'admin']],
            'non-string configured scope' => [['openid', 123]],
            'space delimited entry' => [['openid profile']],
            'empty entry' => [['openid', '']],
        ];
    }

    public function test_it_rejects_an_empty_requested_scope_list(): void
    {
        $registry = new ScopeRegistry;

        $this->expectException(InvalidScopeException::class);

        $registry->assertRequestedScopesAllowed([], ['openid']);
    }

    public function test_it_rejects_unknown_requested_scopes_even_if_the_client_allowlist_contains_them(): void
    {
        $registry = new ScopeRegistry;

        $this->expectException(InvalidScopeException::class);

        $registry->assertRequestedScopesAllowed(['admin'], ['openid', 'admin']);
    }
}
