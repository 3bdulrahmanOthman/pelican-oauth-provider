<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Console;

use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use PanelAuth\OAuthProvider\Contracts\KeyEncryptor;
use PanelAuth\OAuthProvider\Services\EncryptedKeyStore;
use PanelAuth\OAuthProvider\Services\JwtKeyService;
use PanelAuth\OAuthProvider\Tests\Http\HttpTestCase;
use PHPUnit\Framework\Attributes\Test;

final class PruneCommandTest extends HttpTestCase
{
    #[Test]
    public function prune_deletes_expired_credentials_and_reports_counts(): void
    {
        $client = $this->createClient(['confidential' => false, 'secret' => null]);
        $user = $this->createUser();
        $expired = now()->subDays(2);
        $familyId = '00000000-0000-4000-8000-000000000010';

        DB::table('oauth_provider_token_families')->insert([
            'refresh_family_id' => $familyId,
            'client_id' => $client->id,
            'user_id' => $user->id,
            'authorization_code_id' => null,
            'revoked_at' => null,
            'created_at' => $expired,
            'updated_at' => $expired,
        ]);
        DB::table('oauth_provider_refresh_tokens')->insert([
            'token_hash' => hash('sha256', 'expired-refresh-token'),
            'client_id' => $client->id,
            'user_id' => $user->id,
            'refresh_family_id' => $familyId,
            'scopes' => json_encode(['openid'], JSON_THROW_ON_ERROR),
            'expires_at' => $expired,
            'revoked_at' => null,
            'rotated_at' => null,
            'created_at' => $expired,
            'updated_at' => $expired,
        ]);
        DB::table('oauth_provider_access_tokens')->insert([
            'jti_hash' => hash('sha256', 'expired-access-token'),
            'client_id' => $client->id,
            'user_id' => $user->id,
            'authorization_code_id' => null,
            'refresh_family_id' => $familyId,
            'scopes' => json_encode(['openid'], JSON_THROW_ON_ERROR),
            'nonce' => null,
            'authenticated_at' => null,
            'expires_at' => $expired,
            'revoked_at' => null,
            'created_at' => $expired,
            'updated_at' => $expired,
        ]);

        self::assertSame(0, Artisan::call('oauth-provider:prune'));

        $output = Artisan::output();

        self::assertStringContainsString('refresh_tokens: 1', $output);
        self::assertStringContainsString('access_tokens: 1', $output);
        self::assertStringContainsString('token_families: 1', $output);
        self::assertSame(0, DB::table('oauth_provider_refresh_tokens')->count());
        self::assertSame(0, DB::table('oauth_provider_access_tokens')->count());
        self::assertSame(0, DB::table('oauth_provider_token_families')->count());
        self::assertStringNotContainsString(hash('sha256', 'expired-refresh-token'), $output);
        self::assertStringNotContainsString(hash('sha256', 'expired-access-token'), $output);
    }

    #[Test]
    public function prune_keeps_live_credentials_and_is_safe_to_repeat(): void
    {
        $client = $this->createClient(['confidential' => false, 'secret' => null]);
        $this->issueTokens($client, $this->createUser())->assertOk();

        self::assertSame(0, Artisan::call('oauth-provider:prune'));
        self::assertSame(0, Artisan::call('oauth-provider:prune'));

        self::assertSame(1, DB::table('oauth_provider_access_tokens')->count());
        self::assertSame(1, DB::table('oauth_provider_refresh_tokens')->count());
        self::assertSame(1, DB::table('oauth_provider_token_families')->count());
        self::assertStringContainsString('refresh_tokens: 0', Artisan::output());
    }

    #[Test]
    public function prune_failures_produce_a_generic_error_without_internals(): void
    {
        $blockingFile = sys_get_temp_dir().'/oauth-provider-prune-blocker-'.bin2hex(random_bytes(6));
        file_put_contents($blockingFile, 'not a directory');

        try {
            $this->app->instance(
                EncryptedKeyStore::class,
                new EncryptedKeyStore($blockingFile, $this->app->make(KeyEncryptor::class), 2048),
            );
            $this->app->forgetInstance(JwtKeyService::class);

            self::assertNotSame(0, Artisan::call('oauth-provider:prune'));

            $output = Artisan::output();

            self::assertStringContainsString('failed', $output);
            self::assertStringNotContainsString('KeyStorageException', $output);
            self::assertStringNotContainsString('Stack trace', $output);
            self::assertStringNotContainsString($blockingFile, $output);
        } finally {
            unlink($blockingFile);
        }
    }

    #[Test]
    public function prune_reports_committed_credential_counts_before_a_key_store_failure(): void
    {
        $client = $this->createClient(['confidential' => false, 'secret' => null]);
        $user = $this->createUser();
        $expired = now()->subDays(2);

        DB::table('oauth_provider_refresh_tokens')->insert([
            'token_hash' => hash('sha256', 'doomed-refresh-token'),
            'client_id' => $client->id,
            'user_id' => $user->id,
            'refresh_family_id' => '00000000-0000-4000-8000-0000000000c1',
            'scopes' => json_encode(['openid'], JSON_THROW_ON_ERROR),
            'expires_at' => $expired,
            'revoked_at' => null,
            'rotated_at' => null,
            'created_at' => $expired,
            'updated_at' => $expired,
        ]);

        $blockingFile = sys_get_temp_dir().'/oauth-provider-prune-blocker-'.bin2hex(random_bytes(6));
        file_put_contents($blockingFile, 'not a directory');

        try {
            $this->app->instance(
                EncryptedKeyStore::class,
                new EncryptedKeyStore($blockingFile, $this->app->make(KeyEncryptor::class), 2048),
            );
            $this->app->forgetInstance(JwtKeyService::class);

            self::assertNotSame(0, Artisan::call('oauth-provider:prune'));

            $output = Artisan::output();

            self::assertStringContainsString('refresh_tokens: 1', $output);
            self::assertStringContainsString('failed', $output);
            self::assertSame(0, DB::table('oauth_provider_refresh_tokens')->count());
        } finally {
            unlink($blockingFile);
        }
    }
}
