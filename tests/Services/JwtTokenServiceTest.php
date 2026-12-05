<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Services;

use App\Models\User;
use DateTimeImmutable;
use FilesystemIterator;
use Illuminate\Filesystem\Filesystem;
use Illuminate\Support\Facades\Schema;
use Lcobucci\JWT\Encoding\ChainedFormatter;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Signer\Hmac\Sha256 as HmacSha256;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\Rsa\Sha256;
use Lcobucci\JWT\Token\Builder;
use Lcobucci\JWT\Token\Parser;
use Lcobucci\JWT\UnencryptedToken;
use Lcobucci\JWT\Validation\Constraint\IssuedBy;
use Lcobucci\JWT\Validation\Constraint\SignedWith;
use Lcobucci\JWT\Validation\Constraint\StrictValidAt;
use Lcobucci\JWT\Validation\Validator;
use PanelAuth\OAuthProvider\Exceptions\InvalidJwtException;
use PanelAuth\OAuthProvider\Services\EncryptedKeyStore;
use PanelAuth\OAuthProvider\Services\JwtKeyService;
use PanelAuth\OAuthProvider\Services\JwtTokenService;
use PanelAuth\OAuthProvider\Services\ValidatedAccessToken;
use PanelAuth\OAuthProvider\Tests\Support\AuthenticatedTestKeyEncryptor;
use PanelAuth\OAuthProvider\Tests\Support\DatabaseTestCase;
use PanelAuth\OAuthProvider\Tests\Support\TestApplication;
use PHPUnit\Framework\Attributes\DataProvider;
use Psr\Clock\ClockInterface;
use Ramsey\Uuid\Uuid;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use SplFileInfo;

final class JwtTokenServiceTest extends DatabaseTestCase
{
    private const ISSUER = 'https://panel.example';

    private string $directory;

    private JwtKeyService $keyService;

    private JwtTokenService $service;

    private DateTimeImmutable $now;

    protected function setUp(): void
    {
        parent::setUp();

        $this->now = new DateTimeImmutable('2026-11-29 12:00:00 UTC');
        $this->directory = sys_get_temp_dir().'/pelican-oauth-provider-jwt-'.bin2hex(random_bytes(8));
        $this->keyService = new JwtKeyService(
            new EncryptedKeyStore($this->directory, new AuthenticatedTestKeyEncryptor, 2048, 'oauth-provider:keys', 2, new Filesystem, TestApplication::arrayLocks()),
        );
        $this->service = new JwtTokenService(self::ISSUER, $this->keyService, $this->clock($this->now));
    }

    protected function tearDown(): void
    {
        if (is_dir($this->directory)) {
            $iterator = new RecursiveIteratorIterator(
                new RecursiveDirectoryIterator($this->directory, FilesystemIterator::SKIP_DOTS),
                RecursiveIteratorIterator::CHILD_FIRST,
            );

            /** @var SplFileInfo $file */
            foreach ($iterator as $file) {
                if ($file->isDir()) {
                    rmdir($file->getPathname());
                } else {
                    unlink($file->getPathname());
                }
            }

            rmdir($this->directory);
        }

        parent::tearDown();
    }

    public function test_it_validates_a_real_rs256_access_token_and_returns_stored_authorization_data(): void
    {
        [$clientId, $userUuid] = $this->makeIssuedToken();
        $token = $this->issueAccessToken($clientId, $userUuid);

        $validated = $this->service->validateAccessToken($token);

        self::assertInstanceOf(ValidatedAccessToken::class, $validated);
        self::assertSame('raw-access-token-jti', $validated->jti);
        self::assertSame($clientId, $validated->clientId);
        self::assertSame($userUuid, $validated->userUuid);
        self::assertSame(['openid', 'profile'], $validated->scopes);
    }

    public function test_a_retired_key_validates_old_tokens_until_it_is_pruned(): void
    {
        [$clientId, $userUuid] = $this->makeIssuedToken();
        $token = $this->issueAccessToken($clientId, $userUuid);
        $previousKid = $this->keyService->activeKey()->kid;
        $this->keyService->rotate();

        self::assertSame($userUuid, $this->service->validateAccessToken($token)->userUuid);

        $previousRecord = $this->keyService->jwks();
        self::assertContains($previousKid, array_column($previousRecord['keys'], 'kid'));
        $this->keyService->prune(new DateTimeImmutable('@'.(time() + 7200)));

        $this->expectException(InvalidJwtException::class);

        $this->service->validateAccessToken($token);
    }

    public function test_it_rejects_an_unknown_key_id(): void
    {
        [$clientId, $userUuid] = $this->makeIssuedToken();
        $token = $this->issueAccessToken($clientId, $userUuid, headers: ['kid' => str_repeat('z', 22)]);

        $this->expectException(InvalidJwtException::class);

        $this->service->validateAccessToken($token);
    }

    public function test_it_rejects_an_hs256_token_signed_with_the_public_key(): void
    {
        [$clientId, $userUuid] = $this->makeIssuedToken();
        $token = $this->issueAccessToken($clientId, $userUuid, algorithm: 'HS256');
        $parsed = $this->parseToken($token);

        self::assertSame('HS256', $parsed->headers()->get('alg'));
        self::assertTrue($parsed->signature()->hash() !== '');

        $this->expectException(InvalidJwtException::class);

        $this->service->validateAccessToken($token);
    }

    public function test_it_rejects_a_tampered_rs256_signature(): void
    {
        [$clientId, $userUuid] = $this->makeIssuedToken();
        $token = $this->issueAccessToken($clientId, $userUuid);
        $parts = explode('.', $token);
        self::assertCount(3, $parts);
        $signature = base64_decode(strtr($parts[2], '-_', '+/'), true);
        self::assertIsString($signature);
        self::assertNotSame('', $signature);
        $signature[0] = $signature[0] ^ "\xFF";
        $parts[2] = rtrim(strtr(base64_encode($signature), '+/', '-_'), '=');

        $this->expectException(InvalidJwtException::class);

        $this->service->validateAccessToken(implode('.', $parts));
    }

    #[DataProvider('invalidTimeClaims')]
    public function test_it_rejects_missing_or_future_time_claims(array $claims): void
    {
        [$clientId, $userUuid] = $this->makeIssuedToken();
        $token = $this->issueAccessToken($clientId, $userUuid, $claims);

        $this->expectException(InvalidJwtException::class);

        $this->service->validateAccessToken($token);
    }

    public static function invalidTimeClaims(): array
    {
        $now = new DateTimeImmutable('2026-11-29 12:00:00 UTC');

        return [
            'missing issued at' => [['iat' => null]],
            'missing not before' => [['nbf' => null]],
            'missing expiration' => [['exp' => null]],
            'future issued at' => [['iat' => $now->modify('+1 second')]],
            'future not before' => [['nbf' => $now->modify('+1 second')]],
        ];
    }

    #[DataProvider('missingRequiredClaims')]
    public function test_it_rejects_missing_required_authorization_claims(string $claim): void
    {
        [$clientId, $userUuid] = $this->makeIssuedToken();
        $token = $this->issueAccessToken($clientId, $userUuid, [$claim => null]);

        $this->expectException(InvalidJwtException::class);

        $this->service->validateAccessToken($token);
    }

    public static function missingRequiredClaims(): array
    {
        return [
            'token identifier' => ['jti'],
            'subject' => ['sub'],
            'scope' => ['scope'],
        ];
    }

    #[DataProvider('malformedTokens')]
    public function test_it_rejects_malformed_or_oversized_tokens(string $token): void
    {
        $this->expectException(InvalidJwtException::class);

        $this->service->validateAccessToken($token);
    }

    public static function malformedTokens(): array
    {
        return [
            'empty' => [''],
            'not structured' => ['not-a-jwt'],
            'invalid segments' => ['a.b.c'],
            'oversized' => [str_repeat('a', 16_385)],
        ];
    }

    #[DataProvider('malformedAudiences')]
    public function test_it_rejects_malformed_audience_claims(mixed $audience): void
    {
        [$clientId, $userUuid] = $this->makeIssuedToken();
        $token = $this->issueAccessToken($clientId, $userUuid, ['aud' => $audience], rawAudience: true);

        $this->expectException(InvalidJwtException::class);

        $this->service->validateAccessToken($token);
    }

    public static function malformedAudiences(): array
    {
        return [
            'numeric' => [123],
            'empty string' => [''],
            'empty array' => [[]],
            'nested array' => [[['unexpected']]],
        ];
    }

    public function test_it_rejects_a_token_with_multiple_audiences(): void
    {
        [$clientId, $userUuid] = $this->makeIssuedToken();
        $token = $this->issueAccessToken($clientId, $userUuid, [
            'aud' => [$clientId, str_repeat('b', 43)],
        ]);

        $this->expectException(InvalidJwtException::class);

        $this->service->validateAccessToken($token);
    }

    public function test_it_rejects_a_wrong_issuer(): void
    {
        [$clientId, $userUuid] = $this->makeIssuedToken();
        $token = $this->issueAccessToken($clientId, $userUuid, claims: ['iss' => 'https://other.example']);

        $this->expectException(InvalidJwtException::class);

        $this->service->validateAccessToken($token);
    }

    public function test_it_rejects_an_audience_that_does_not_match_the_stored_client(): void
    {
        [$clientId, $userUuid] = $this->makeIssuedToken();
        $token = $this->issueAccessToken($clientId, $userUuid, claims: ['aud' => str_repeat('c', 43)]);

        $this->expectException(InvalidJwtException::class);

        $this->service->validateAccessToken($token);
    }

    public function test_it_rejects_an_expired_token(): void
    {
        [$clientId, $userUuid] = $this->makeIssuedToken();
        $token = $this->issueAccessToken($clientId, $userUuid, claims: ['exp' => $this->now->modify('-1 second')]);

        $this->expectException(InvalidJwtException::class);

        $this->service->validateAccessToken($token);
    }

    public function test_it_rejects_a_revoked_token(): void
    {
        [$clientId, $userUuid, $accessToken] = $this->makeIssuedToken(withRecord: true);
        $accessToken->revoke();
        $token = $this->issueAccessToken($clientId, $userUuid);

        $this->expectException(InvalidJwtException::class);

        $this->service->validateAccessToken($token);
    }

    public function test_it_rejects_a_token_expired_in_the_database_before_its_jwt_claim(): void
    {
        [$clientId, $userUuid, $accessToken] = $this->makeIssuedToken(withRecord: true);
        $accessToken->expires_at = $this->now->modify('-1 second');
        $accessToken->save();
        $token = $this->issueAccessToken($clientId, $userUuid);

        $this->expectException(InvalidJwtException::class);

        $this->service->validateAccessToken($token);
    }

    public function test_it_rejects_a_valid_signature_without_a_stored_token(): void
    {
        [$clientId, $userUuid, $accessToken] = $this->makeIssuedToken(withRecord: true);
        $accessToken->delete();
        $token = $this->issueAccessToken($clientId, $userUuid);

        $this->expectException(InvalidJwtException::class);

        $this->service->validateAccessToken($token);
    }

    public function test_it_rejects_a_token_whose_client_is_revoked(): void
    {
        [$clientId, $userUuid, $accessToken] = $this->makeIssuedToken(withRecord: true);
        $accessToken->client->revoke();
        $token = $this->issueAccessToken($clientId, $userUuid);

        $this->expectException(InvalidJwtException::class);

        $this->service->validateAccessToken($token);
    }

    public function test_it_rejects_a_subject_that_does_not_match_the_stored_user(): void
    {
        [$clientId] = $this->makeIssuedToken();
        $token = $this->issueAccessToken($clientId, (string) Uuid::uuid4());

        $this->expectException(InvalidJwtException::class);

        $this->service->validateAccessToken($token);
    }

    public function test_it_rejects_a_token_from_a_revoked_refresh_family(): void
    {
        [$clientId, $userUuid, $accessToken] = $this->makeIssuedToken(withRecord: true);
        Schema::getConnection()->table('oauth_provider_token_families')
            ->where('refresh_family_id', $accessToken->refresh_family_id)
            ->update(['revoked_at' => '2026-11-29 12:00:00']);
        $token = $this->issueAccessToken($clientId, $userUuid);

        $this->expectException(InvalidJwtException::class);

        $this->service->validateAccessToken($token);
    }

    #[DataProvider('mismatchedFamilyOwnership')]
    public function test_it_rejects_a_token_whose_family_belongs_to_another_owner(string $ownership): void
    {
        [$clientId, $userUuid, $accessToken] = $this->makeIssuedToken(withRecord: true);
        $attributes = $ownership === 'client'
            ? ['client_id' => $this->insertClient(['client_id' => str_repeat('c', 43)])]
            : ['user_id' => $this->insertUser()];
        Schema::getConnection()->table('oauth_provider_token_families')
            ->where('refresh_family_id', $accessToken->refresh_family_id)
            ->update($attributes);
        $token = $this->issueAccessToken($clientId, $userUuid);

        $this->expectException(InvalidJwtException::class);

        $this->service->validateAccessToken($token);
    }

    public static function mismatchedFamilyOwnership(): array
    {
        return [
            'another client' => ['client'],
            'another user' => ['user'],
        ];
    }

    public function test_it_rejects_scopes_that_do_not_match_the_stored_token(): void
    {
        [$clientId, $userUuid] = $this->makeIssuedToken();
        $token = $this->issueAccessToken($clientId, $userUuid, claims: ['scope' => 'openid']);

        $this->expectException(InvalidJwtException::class);

        $this->service->validateAccessToken($token);
    }

    public function test_it_issues_a_five_minute_id_token_with_nonce_and_a_valid_signature(): void
    {
        $userUuid = (string) Uuid::uuid4();
        $clientId = str_repeat('a', 43);
        $idToken = $this->service->issueIdToken($userUuid, $clientId, 'nonce-value');
        $token = $this->parseToken($idToken);

        self::assertSame(self::ISSUER, $token->claims()->get('iss'));
        self::assertSame($userUuid, $token->claims()->get('sub'));
        self::assertSame([$clientId], $token->claims()->get('aud'));
        self::assertSame('id_token', $token->claims()->get('token_type'));
        self::assertSame('nonce-value', $token->claims()->get('nonce'));
        self::assertFalse($token->claims()->has('auth_time'));
        self::assertSame(300, $token->claims()->get('exp')->getTimestamp() - $token->claims()->get('iat')->getTimestamp());

        $publicKey = $this->keyService->publicKey($token->headers()->get('kid'));
        $publicKeyDetails = openssl_pkey_get_details($publicKey);
        self::assertIsArray($publicKeyDetails);
        self::assertIsString($publicKeyDetails['key']);
        (new Validator)->assert(
            $token,
            new SignedWith(new Sha256, InMemory::plainText($publicKeyDetails['key'])),
            new StrictValidAt($this->clock($this->now)),
            new IssuedBy(self::ISSUER),
        );
    }

    public function test_it_includes_a_supplied_authentication_time_in_the_id_token(): void
    {
        $authTime = $this->now->getTimestamp() - 30;
        $idToken = $this->service->issueIdToken(
            (string) Uuid::uuid4(),
            str_repeat('a', 43),
            null,
            $authTime,
        );

        self::assertSame($authTime, $this->parseToken($idToken)->claims()->get('auth_time'));
    }

    public function test_it_validates_an_id_token_hint_for_the_expected_client(): void
    {
        $clientId = str_repeat('a', 43);
        $userUuid = (string) Uuid::uuid4();
        $hint = $this->service->issueIdToken($userUuid, $clientId, 'hint-nonce');

        self::assertSame($userUuid, $this->service->validateIdTokenHint($hint, $clientId));
    }

    public function test_it_rejects_an_access_token_as_an_id_token_hint(): void
    {
        [$clientId, $userUuid] = $this->makeIssuedToken();
        $hint = $this->issueAccessToken($clientId, $userUuid);

        $this->expectException(InvalidJwtException::class);

        $this->service->validateIdTokenHint($hint, $clientId);
    }

    public function test_it_accepts_a_recently_expired_id_token_hint(): void
    {
        $clientId = str_repeat('a', 43);
        $userUuid = (string) Uuid::uuid4();
        $hint = $this->service->issueIdToken($userUuid, $clientId, 'hint-nonce');
        $laterService = new JwtTokenService(
            self::ISSUER,
            $this->keyService,
            $this->clock($this->now->modify('+6 minutes')),
        );

        self::assertSame($userUuid, $laterService->validateIdTokenHint($hint, $clientId));
    }

    #[DataProvider('invalidIdTokenHints')]
    public function test_it_rejects_invalid_id_token_hints(string $token, string $clientId): void
    {
        $this->expectException(InvalidJwtException::class);

        $this->service->validateIdTokenHint($token, $clientId);
    }

    /** @return iterable<string, array{string, string}> */
    public static function invalidIdTokenHints(): iterable
    {
        $now = new DateTimeImmutable('2026-11-29 12:00:00 UTC');
        $clientId = str_repeat('a', 43);

        yield 'malformed' => ['not-a-jwt', $clientId];
        yield 'oversized' => [str_repeat('a', 16_385), $clientId];
        yield 'wrong audience' => [$clientId, str_repeat('b', 43)];
    }

    public function test_it_omits_the_id_token_nonce_when_none_was_supplied(): void
    {
        $idToken = $this->service->issueIdToken(
            (string) Uuid::uuid4(),
            str_repeat('a', 43),
            null,
        );

        self::assertFalse($this->parseToken($idToken)->claims()->has('nonce'));
        self::assertFalse($this->parseToken($idToken)->claims()->has('auth_time'));
    }

    /** @return array{string, string} */
    private function makeIssuedToken(bool $withRecord = false): array
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $userUuid = User::query()->findOrFail($userId)->uuid;
        $record = $this->makeAccessToken($client->id, $userId, [
            'jti' => 'raw-access-token-jti',
            'scopes' => ['openid', 'profile'],
        ]);

        return $withRecord
            ? [$client->client_id, $userUuid, $record]
            : [$client->client_id, $userUuid];
    }

    /**
     * @param  array<string, mixed>  $claims
     * @param  array<string, string>  $headers
     */
    private function issueAccessToken(
        string $clientId,
        string $userUuid,
        array $claims = [],
        array $headers = [],
        string $algorithm = 'RS256',
        bool $rawAudience = false,
    ): string {
        $key = $this->keyService->activeKey();
        self::assertTrue(openssl_pkey_export($key->privateKey, $privateKeyPem));
        $publicKeyDetails = openssl_pkey_get_details($key->publicKey);
        self::assertIsArray($publicKeyDetails);
        self::assertIsString($publicKeyDetails['key']);
        $publicKeyPem = $publicKeyDetails['key'];
        $builder = Builder::new($encoder = new JoseEncoder, ChainedFormatter::default());

        foreach (array_merge([
            'iss' => self::ISSUER,
            'sub' => $userUuid,
            'aud' => $clientId,
            'jti' => 'raw-access-token-jti',
            'iat' => $this->now,
            'nbf' => $this->now,
            'exp' => $this->now->modify('+1 hour'),
            'scope' => 'openid profile',
        ], $claims) as $name => $value) {
            if ($value === null) {
                continue;
            }

            $builder = match ($name) {
                'iss' => $builder->issuedBy((string) $value),
                'sub' => $builder->relatedTo((string) $value),
                'aud' => $rawAudience
                    ? $builder
                    : (is_array($value)
                        ? $builder->permittedFor(...array_map(static fn (mixed $audience): string => (string) $audience, $value))
                        : $builder->permittedFor((string) $value)),
                'jti' => $builder->identifiedBy((string) $value),
                'iat' => $builder->issuedAt($this->dateClaim($value)),
                'nbf' => $builder->canOnlyBeUsedAfter($this->dateClaim($value)),
                'exp' => $builder->expiresAt($this->dateClaim($value)),
                default => $builder->withClaim($name, $value),
            };
        }

        foreach (array_merge(['kid' => $key->kid], $headers) as $name => $value) {
            $builder = $builder->withHeader($name, $value);
        }

        if ($algorithm === 'HS256') {
            $token = $builder->getToken(new HmacSha256, InMemory::plainText($publicKeyPem));
            $signer = new HmacSha256;
            $signingKey = $publicKeyPem;
        } else {
            $token = $builder->getToken(new Sha256, InMemory::plainText($privateKeyPem));
            $signer = new Sha256;
            $signingKey = $privateKeyPem;
        }

        if (! $rawAudience) {
            return $token->toString();
        }

        $parts = explode('.', $token->toString());
        $payload = $encoder->jsonDecode($encoder->base64UrlDecode($parts[1]));
        self::assertIsArray($payload);
        $payload['aud'] = $claims['aud'] ?? $clientId;
        $parts[1] = $encoder->base64UrlEncode($encoder->jsonEncode($payload));
        $parts[2] = $encoder->base64UrlEncode($signer->sign(
            $parts[0].'.'.$parts[1],
            InMemory::plainText($signingKey),
        ));

        return implode('.', $parts);
    }

    private function dateClaim(mixed $value): DateTimeImmutable
    {
        self::assertInstanceOf(DateTimeImmutable::class, $value);

        return $value;
    }

    private function parseToken(string $token): UnencryptedToken
    {
        $parsed = (new Parser(new JoseEncoder))->parse($token);
        self::assertInstanceOf(UnencryptedToken::class, $parsed);

        return $parsed;
    }

    private function clock(DateTimeImmutable $now): ClockInterface
    {
        return new class($now) implements ClockInterface
        {
            public function __construct(private readonly DateTimeImmutable $now) {}

            public function now(): DateTimeImmutable
            {
                return $this->now;
            }
        };
    }
}
