<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Providers;

use Illuminate\Contracts\Foundation\Application;
use Illuminate\Support\ServiceProvider;
use PanelAuth\OAuthProvider\Contracts\KeyEncryptor;
use PanelAuth\OAuthProvider\Encryption\LaravelKeyEncryptor;
use PanelAuth\OAuthProvider\Services\EncryptedKeyStore;

final class OAuthProviderServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->app->singleton(KeyEncryptor::class, LaravelKeyEncryptor::class);

        $this->app->singleton(EncryptedKeyStore::class, function (Application $app): EncryptedKeyStore {
            return new EncryptedKeyStore(
                (string) config('oauth-provider.signing_keys.directory'),
                $app->make(KeyEncryptor::class),
                (int) config('oauth-provider.signing_keys.rsa_bits', 3072),
            );
        });
    }

    public function boot(): void {}
}
