<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Console;

use Illuminate\Support\Facades\Artisan;
use PanelAuth\OAuthProvider\Contracts\KeyEncryptor;
use PanelAuth\OAuthProvider\Services\EncryptedKeyStore;
use PanelAuth\OAuthProvider\Services\JwtKeyService;
use PanelAuth\OAuthProvider\Tests\Http\HttpTestCase;
use PHPUnit\Framework\Attributes\Test;

final class KeysCommandTest extends HttpTestCase
{
    #[Test]
    public function status_lists_key_metadata_without_private_material(): void
    {
        $keys = $this->app->make(JwtKeyService::class);
        $kid = $keys->activeKey()->kid;
        $keys->rotate();
        $store = $this->app->make(EncryptedKeyStore::class);

        self::assertSame(0, Artisan::call('oauth-provider:keys'));

        $output = Artisan::output();

        foreach ($store->records() as $record) {
            self::assertStringContainsString($record['kid'], $output);
            self::assertStringNotContainsString($record['private_key'], $output);
            self::assertStringNotContainsString($record['public_key'], $output);
        }

        self::assertStringContainsString($kid, $output);
        self::assertStringNotContainsString('PRIVATE KEY', $output);
    }

    #[Test]
    public function status_reports_an_empty_store_without_creating_keys(): void
    {
        self::assertSame(0, Artisan::call('oauth-provider:keys'));

        $output = Artisan::output();

        self::assertStringContainsString('No signing keys exist', $output);
        self::assertNull($this->app->make(EncryptedKeyStore::class)->activeKeyId());
    }

    #[Test]
    public function generate_bootstraps_an_active_key_and_is_idempotent(): void
    {
        self::assertSame(0, Artisan::call('oauth-provider:keys', ['--generate' => true]));
        $kid = $this->app->make(EncryptedKeyStore::class)->activeKeyId();

        self::assertNotNull($kid);
        self::assertStringContainsString($kid, Artisan::output());

        self::assertSame(0, Artisan::call('oauth-provider:keys', ['--generate' => true]));
        self::assertSame($kid, $this->app->make(EncryptedKeyStore::class)->activeKeyId());
        self::assertCount(1, $this->app->make(EncryptedKeyStore::class)->records());
    }

    #[Test]
    public function rotate_activates_a_new_key_and_retires_the_previous_one(): void
    {
        $store = $this->app->make(EncryptedKeyStore::class);
        $previousKid = $this->app->make(JwtKeyService::class)->activeKey()->kid;

        self::assertSame(0, Artisan::call('oauth-provider:keys', ['--rotate' => true]));

        $output = Artisan::output();
        $activeKid = $store->activeKeyId();

        self::assertNotNull($activeKid);
        self::assertNotSame($previousKid, $activeKid);
        self::assertStringContainsString($activeKid, $output);
        self::assertNotNull($store->record($previousKid)['retired_at']);

        foreach ($store->records() as $record) {
            self::assertStringNotContainsString($record['private_key'], $output);
            self::assertStringNotContainsString($record['public_key'], $output);
        }

        self::assertStringNotContainsString('PRIVATE KEY', $output);
    }

    #[Test]
    public function generate_and_rotate_together_are_rejected(): void
    {
        self::assertNotSame(0, Artisan::call('oauth-provider:keys', ['--generate' => true, '--rotate' => true]));
        self::assertSame([], $this->app->make(EncryptedKeyStore::class)->records());
    }

    #[Test]
    public function storage_failures_produce_a_generic_error_without_internals(): void
    {
        $blockingFile = sys_get_temp_dir().'/oauth-provider-keys-blocker-'.bin2hex(random_bytes(6));
        file_put_contents($blockingFile, 'not a directory');

        try {
            $this->app->instance(
                EncryptedKeyStore::class,
                new EncryptedKeyStore($blockingFile, $this->app->make(KeyEncryptor::class), 2048),
            );

            self::assertNotSame(0, Artisan::call('oauth-provider:keys', ['--generate' => true]));

            $output = Artisan::output();

            self::assertStringContainsString('failed', $output);
            self::assertStringNotContainsString('KeyStorageException', $output);
            self::assertStringNotContainsString('Stack trace', $output);
            self::assertStringNotContainsString($blockingFile, $output);
        } finally {
            unlink($blockingFile);
        }
    }
}
