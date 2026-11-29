<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests;

use PanelAuth\OAuthProvider\Exceptions\InvalidPkceException;
use PanelAuth\OAuthProvider\Services\PkceValidator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class PkceValidatorTest extends TestCase
{
    public function test_it_generates_the_rfc7636_s256_challenge(): void
    {
        $validator = new PkceValidator;

        self::assertSame(
            'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
            $validator->createChallenge('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'),
        );
    }

    public function test_it_accepts_verifier_length_boundaries(): void
    {
        $validator = new PkceValidator;

        $validator->validateVerifier(str_repeat('a', 43));
        $validator->validateVerifier(str_repeat('~', 128));

        self::assertTrue(true);
    }

    #[DataProvider('invalidVerifiers')]
    public function test_it_rejects_invalid_verifiers(string $verifier): void
    {
        $validator = new PkceValidator;

        $this->expectException(InvalidPkceException::class);

        $validator->validateVerifier($verifier);
    }

    public static function invalidVerifiers(): array
    {
        return [
            'empty' => [''],
            'too short' => [str_repeat('a', 42)],
            'too long' => [str_repeat('a', 129)],
            'space' => [str_repeat('a', 42).' a'],
            'plus' => [str_repeat('a', 42).'+'],
            'slash' => [str_repeat('a', 42).'/'],
            'equals' => [str_repeat('a', 42).'='],
            'unicode' => [str_repeat('a', 42).'é'],
        ];
    }

    public function test_it_accepts_a_valid_challenge(): void
    {
        $validator = new PkceValidator;

        $validator->validateChallenge('E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM');

        self::assertTrue(true);
    }

    #[DataProvider('invalidChallenges')]
    public function test_it_rejects_invalid_challenges(string $challenge): void
    {
        $validator = new PkceValidator;

        $this->expectException(InvalidPkceException::class);

        $validator->validateChallenge($challenge);
    }

    public static function invalidChallenges(): array
    {
        return [
            'empty' => [''],
            'too short' => [str_repeat('A', 42)],
            'too long by one' => [str_repeat('A', 44)],
            'too long' => [str_repeat('A', 129)],
            'dot character' => [str_repeat('.', 43)],
            'tilde character' => [str_repeat('~', 43)],
            'padding' => ['E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM='],
            'invalid character' => ['E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-c!'],
            'noncanonical padding bits' => [str_repeat('A', 42).'B'],
        ];
    }

    #[DataProvider('invalidChallengeMethods')]
    public function test_it_requires_s256(string $method): void
    {
        $validator = new PkceValidator;

        $this->expectException(InvalidPkceException::class);

        $validator->validateChallengeMethod($method);
    }

    public static function invalidChallengeMethods(): array
    {
        return [
            'empty' => [''],
            'plain' => ['plain'],
            'lowercase' => ['s256'],
            'whitespace' => ['S256 '],
        ];
    }

    public function test_it_accepts_only_s256(): void
    {
        $validator = new PkceValidator;

        $validator->validateChallengeMethod('S256');

        self::assertTrue(true);
    }

    public function test_it_verifies_matching_and_non_matching_pairs(): void
    {
        $validator = new PkceValidator;
        $verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
        $challenge = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';

        self::assertTrue($validator->verify($verifier, $challenge));
        self::assertFalse($validator->verify($verifier, 'A9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM'));
    }

    public function test_it_rejects_invalid_input_during_verification(): void
    {
        $validator = new PkceValidator;

        $this->expectException(InvalidPkceException::class);

        $validator->verify('short', 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM');
    }
}
