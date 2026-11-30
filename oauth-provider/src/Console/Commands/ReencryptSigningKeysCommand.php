<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Console\Commands;

use Illuminate\Console\Command;
use PanelAuth\OAuthProvider\Services\EncryptedKeyStore;
use Throwable;

final class ReencryptSigningKeysCommand extends Command
{
    protected $signature = 'oauth-provider:reencrypt-signing-keys';

    protected $description = 'Re-encrypt OAuth signing keys with the current application key while the provider is disabled';

    public function handle(): int
    {
        if (config('oauth-provider.enabled') !== false) {
            $this->components->error('Disable the OAuth provider before re-encrypting signing keys.');

            return self::FAILURE;
        }

        try {
            $count = $this->laravel->make(EncryptedKeyStore::class)->reencrypt();
        } catch (Throwable) {
            $this->components->error('OAuth signing keys could not be re-encrypted. Keep APP_PREVIOUS_KEYS configured and retry.');

            return self::FAILURE;
        }

        $this->components->info("Re-encrypted {$count} signing key record(s).");

        return self::SUCCESS;
    }
}
