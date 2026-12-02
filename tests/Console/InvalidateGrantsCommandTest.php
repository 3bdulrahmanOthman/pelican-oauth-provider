<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Console;

use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use PanelAuth\OAuthProvider\Tests\Http\HttpTestCase;
use PHPUnit\Framework\Attributes\Test;

final class InvalidateGrantsCommandTest extends HttpTestCase
{
    #[Test]
    public function disabled_mode_invalidates_every_grant_without_revoking_clients(): void
    {
        $client = $this->createClient(['confidential' => false, 'secret' => null]);
        $user = $this->createUser();
        $tokens = $this->issueTokens($client, $user);
        $tokens->assertOk();
        $now = now();

        DB::table('oauth_provider_authorization_codes')->insert([
            'code_hash' => hash('sha256', 'pending-authorization-code'),
            'client_id' => $client->id,
            'user_id' => $user->id,
            'redirect_uri' => $client->redirect_uris[0],
            'scopes' => json_encode(['openid'], JSON_THROW_ON_ERROR),
            'expires_at' => $now->copy()->addMinute(),
            'created_at' => $now,
            'updated_at' => $now,
        ]);

        config(['oauth-provider.enabled' => false]);

        self::assertSame(0, Artisan::call('oauth-provider:invalidate-grants'));

        foreach ([
            'oauth_provider_authorization_codes',
            'oauth_provider_access_tokens',
            'oauth_provider_refresh_tokens',
            'oauth_provider_token_families',
        ] as $table) {
            self::assertSame(0, DB::table($table)->whereNull('revoked_at')->count(), $table);
        }

        self::assertNull($client->fresh()?->revoked_at);
    }

    #[Test]
    public function repeated_invalidation_preserves_the_original_revocation_timestamps(): void
    {
        $client = $this->createClient(['confidential' => false, 'secret' => null]);
        $tokens = $this->issueTokens($client, $this->createUser());
        $tokens->assertOk();
        config(['oauth-provider.enabled' => false]);
        self::assertSame(0, Artisan::call('oauth-provider:invalidate-grants'));
        $tables = [
            'oauth_provider_authorization_codes',
            'oauth_provider_access_tokens',
            'oauth_provider_refresh_tokens',
            'oauth_provider_token_families',
        ];
        $original = [];

        foreach ($tables as $table) {
            $original[$table] = DB::table($table)->pluck('revoked_at')->all();
        }

        $this->travel(1)->minutes();
        self::assertSame(0, Artisan::call('oauth-provider:invalidate-grants'));

        foreach ($tables as $table) {
            self::assertSame($original[$table], DB::table($table)->pluck('revoked_at')->all(), $table);
        }
    }

    #[Test]
    public function the_command_refuses_to_run_while_the_provider_is_enabled(): void
    {
        $client = $this->createClient(['confidential' => false, 'secret' => null]);
        $tokens = $this->issueTokens($client, $this->createUser());
        $tokens->assertOk();

        self::assertNotSame(0, Artisan::call('oauth-provider:invalidate-grants'));

        self::assertNull($client->fresh()?->revoked_at);
        foreach ([
            'oauth_provider_access_tokens',
            'oauth_provider_refresh_tokens',
            'oauth_provider_token_families',
        ] as $table) {
            self::assertSame(1, DB::table($table)->whereNull('revoked_at')->count(), $table);
        }
    }
}
