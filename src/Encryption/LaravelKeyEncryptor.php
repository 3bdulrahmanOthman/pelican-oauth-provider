<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Encryption;

use Illuminate\Support\Facades\Crypt;
use PanelAuth\OAuthProvider\Contracts\KeyEncryptor;

final class LaravelKeyEncryptor implements KeyEncryptor
{
    public function encrypt(string $plaintext): string
    {
        return Crypt::encryptString($plaintext);
    }

    public function decrypt(string $ciphertext): string
    {
        return Crypt::decryptString($ciphertext);
    }
}
