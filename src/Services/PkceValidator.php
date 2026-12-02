<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Services;

use PanelAuth\OAuthProvider\Exceptions\InvalidPkceException;

final class PkceValidator
{
    private const UNRESERVED_PATTERN = '/\A[A-Za-z0-9._~-]{43,128}\z/';

    private const CHALLENGE_PATTERN = '/\A[A-Za-z0-9_-]{43}\z/';

    public function validateVerifier(string $verifier): void
    {
        if (preg_match(self::UNRESERVED_PATTERN, $verifier) !== 1) {
            throw new InvalidPkceException;
        }
    }

    public function validateChallenge(string $challenge): void
    {
        if (preg_match(self::CHALLENGE_PATTERN, $challenge) !== 1) {
            throw new InvalidPkceException;
        }

        $decoded = base64_decode(strtr($challenge, '-_', '+/').'=', true);

        if ($decoded === false
            || rtrim(strtr(base64_encode($decoded), '+/', '-_'), '=') !== $challenge) {
            throw new InvalidPkceException;
        }
    }

    public function validateChallengeMethod(string $method): void
    {
        if ($method !== 'S256') {
            throw new InvalidPkceException;
        }
    }

    public function createChallenge(string $verifier): string
    {
        $this->validateVerifier($verifier);

        return rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');
    }

    public function verify(string $verifier, string $challenge): bool
    {
        $this->validateVerifier($verifier);
        $this->validateChallenge($challenge);

        return hash_equals($this->createChallenge($verifier), $challenge);
    }
}
