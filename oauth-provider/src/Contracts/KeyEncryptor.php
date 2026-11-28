<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Contracts;

interface KeyEncryptor
{
    public function encrypt(string $plaintext): string;

    public function decrypt(string $ciphertext): string;
}
