<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Console;

use Defuse\Crypto\Crypto;
use Defuse\Crypto\Exception\WrongKeyOrModifiedCiphertextException;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Crypt;
use PanelAuth\OAuthProvider\Exceptions\KeyStorageException;
use PanelAuth\OAuthProvider\Services\EncryptedKeyStore;
use PanelAuth\OAuthProvider\Services\LeaguePayloadKey;
use PanelAuth\OAuthProvider\Tests\Http\HttpTestCase;
use PHPUnit\Framework\Attributes\Test;

final class ApplicationKeyRotationTest extends HttpTestCase
{
    #[Test]
    public function signing_keys_transition_through_previous_keys_and_reencrypt_under_the_current_key(): void
    {
        $previousKey = config('app.key');
        self::assertIsString($previousKey);
        $store = $this->app->make(EncryptedKeyStore::class);
        $kid = $store->create();
        $retiredKid = $store->create();
        $retiredAt = time() + 10;
        $store->retire($retiredKid, $retiredAt);
        $store->setActiveKeyId($kid, time());
        $publicJwk = $store->publicJwk($kid);
        $retiredPublicJwk = $store->publicJwk($retiredKid);
        $previousCiphertext = $store->record($kid)['private_key'];
        $previousRetiredCiphertext = $store->record($retiredKid)['private_key'];
        $record = $store->record($kid);
        $retiredRecord = $store->record($retiredKid);
        $currentKey = 'base64:'.base64_encode(str_repeat("\x02", 32));

        config([
            'app.key' => $currentKey,
            'app.previous_keys' => [$previousKey],
            'oauth-provider.enabled' => false,
        ]);
        $this->refreshEncrypter();

        self::assertArrayHasKey('rsa', openssl_pkey_get_details($store->privateKey($kid)));
        self::assertSame(0, Artisan::call('oauth-provider:reencrypt-signing-keys'));

        $currentCiphertext = $store->record($kid)['private_key'];
        self::assertNotSame($previousCiphertext, $currentCiphertext);
        self::assertNotSame($previousRetiredCiphertext, $store->record($retiredKid)['private_key']);
        self::assertSame($publicJwk, $store->publicJwk($kid));
        self::assertSame($retiredPublicJwk, $store->publicJwk($retiredKid));
        self::assertSame($kid, $store->activeKeyId());
        self::assertSame($record['created_at'], $store->record($kid)['created_at']);
        self::assertSame($retiredRecord['created_at'], $store->record($retiredKid)['created_at']);
        self::assertSame($retiredAt, $store->record($retiredKid)['retired_at']);

        config(['app.previous_keys' => []]);
        $this->refreshEncrypter();

        self::assertArrayHasKey('rsa', openssl_pkey_get_details($store->privateKey($kid)));
        self::assertArrayHasKey('rsa', openssl_pkey_get_details($store->privateKey($retiredKid)));
    }

    #[Test]
    public function signing_key_reencryption_refuses_to_run_while_the_provider_is_enabled(): void
    {
        $store = $this->app->make(EncryptedKeyStore::class);
        $kid = $store->create();
        $ciphertext = $store->record($kid)['private_key'];

        self::assertNotSame(0, Artisan::call('oauth-provider:reencrypt-signing-keys'));
        self::assertSame($ciphertext, $store->record($kid)['private_key']);
    }

    #[Test]
    public function signing_keys_fail_closed_after_rotation_without_the_previous_key(): void
    {
        $store = $this->app->make(EncryptedKeyStore::class);
        $kid = $store->create();

        config(['app.key' => 'base64:'.base64_encode(str_repeat("\x03", 32))]);
        $this->refreshEncrypter();

        $this->expectException(KeyStorageException::class);

        $store->privateKey($kid);
    }

    #[Test]
    public function application_key_rotation_intentionally_invalidates_league_opaque_payloads(): void
    {
        $previousKey = 'base64:'.base64_encode(str_repeat("\x01", 32));
        $currentKey = 'base64:'.base64_encode(str_repeat("\x02", 32));
        $previousPayloadKey = LeaguePayloadKey::fromApplicationKey($previousKey)->key();
        $currentPayloadKey = LeaguePayloadKey::fromApplicationKey($currentKey)->key();

        self::assertNotSame($previousPayloadKey->getRawBytes(), $currentPayloadKey->getRawBytes());
        $ciphertext = Crypto::encrypt('opaque-grant', $previousPayloadKey);

        $this->expectException(WrongKeyOrModifiedCiphertextException::class);

        Crypto::decrypt($ciphertext, $currentPayloadKey);
    }

    private function refreshEncrypter(): void
    {
        $this->app->forgetInstance('encrypter');
        Crypt::clearResolvedInstance('encrypter');
    }
}
