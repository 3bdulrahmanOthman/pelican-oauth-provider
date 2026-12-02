<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Services;

use Defuse\Crypto\Encoding;
use Defuse\Crypto\Key;
use RuntimeException;

final class LeaguePayloadKey
{
    private function __construct(private readonly Key $key) {}

    public static function fromApplicationKey(mixed $applicationKey): self
    {
        if (! is_string($applicationKey) || ! str_starts_with($applicationKey, 'base64:')) {
            throw new RuntimeException('The OAuth provider requires a base64-encoded 32-byte application key.');
        }

        $decodedKey = base64_decode(substr($applicationKey, 7), true);

        if ($decodedKey === false || strlen($decodedKey) !== 32) {
            throw new RuntimeException('The OAuth provider requires a base64-encoded 32-byte application key.');
        }

        $derivedKey = hash_hkdf(
            'sha256',
            $decodedKey,
            32,
            'pelican-oauth-provider/league-payload-key/v1',
        );

        if (strlen($derivedKey) !== 32) {
            throw new RuntimeException('The OAuth provider could not derive its payload encryption key.');
        }

        return new self(Key::loadFromAsciiSafeString(Encoding::saveBytesToChecksummedAsciiSafeString(
            Key::KEY_CURRENT_VERSION,
            $derivedKey,
        )));
    }

    public function key(): Key
    {
        return $this->key;
    }
}
