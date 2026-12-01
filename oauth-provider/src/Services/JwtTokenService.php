<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Services;

use DateTimeImmutable;
use Illuminate\Support\Facades\DB;
use InvalidArgumentException;
use Lcobucci\JWT\Builder as JwtBuilder;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\JwtFacade;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\Rsa\Sha256;
use Lcobucci\JWT\Token\Parser;
use Lcobucci\JWT\UnencryptedToken;
use Lcobucci\JWT\Validation\Constraint\IssuedBy;
use Lcobucci\JWT\Validation\Constraint\PermittedFor;
use Lcobucci\JWT\Validation\Constraint\SignedWith;
use Lcobucci\JWT\Validation\Constraint\StrictValidAt;
use Lcobucci\JWT\Validation\Validator;
use PanelAuth\OAuthProvider\Exceptions\InvalidJwtException;
use PanelAuth\OAuthProvider\Exceptions\KeyStorageException;
use PanelAuth\OAuthProvider\Models\AccessToken;
use PanelAuth\OAuthProvider\Models\OAuthClient;
use PanelAuth\OAuthProvider\Models\TokenFamily;
use Psr\Clock\ClockInterface;
use Throwable;

final class JwtTokenService
{
    /** @var non-empty-string */
    private readonly string $issuer;

    private const KID_PATTERN = '/\A[A-Za-z0-9_-]{22}\z/';

    private const MAX_TOKEN_LENGTH = 16_384;

    private readonly ClockInterface $clock;

    private readonly JwtFacade $facade;

    public function __construct(
        string $issuer,
        private readonly JwtKeyService $keyService,
        ?ClockInterface $clock = null,
    ) {
        if ($issuer === '') {
            throw new InvalidArgumentException('The JWT issuer cannot be empty.');
        }

        $this->issuer = $issuer;

        $this->clock = $clock ?? new class implements ClockInterface
        {
            public function now(): DateTimeImmutable
            {
                return new DateTimeImmutable;
            }
        };

        $parser = new Parser(new JoseEncoder);
        $this->facade = new JwtFacade($parser, $this->clock);
    }

    public function validateAccessToken(string $jwt): ValidatedAccessToken
    {
        try {
            if ($jwt === '' || strlen($jwt) > self::MAX_TOKEN_LENGTH) {
                throw new InvalidJwtException;
            }

            $token = (new Parser(new JoseEncoder))->parse($jwt);

            if (! $token instanceof UnencryptedToken) {
                throw new InvalidJwtException;
            }

            $kid = $token->headers()->get('kid');

            if (! is_string($kid) || preg_match(self::KID_PATTERN, $kid) !== 1) {
                throw new InvalidJwtException;
            }

            $publicKey = $this->keyService->publicKey($kid);
            $publicKeyDetails = openssl_pkey_get_details($publicKey);
            $publicKeyPem = is_array($publicKeyDetails) ? ($publicKeyDetails['key'] ?? null) : null;

            if (! is_string($publicKeyPem) || $publicKeyPem === '') {
                throw new InvalidJwtException;
            }

            $audiences = $token->claims()->get('aud');

            if (! is_array($audiences)
                || count($audiences) !== 1
                || ! is_string($audiences[0] ?? null)
                || $audiences[0] === '') {
                throw new InvalidJwtException;
            }

            $audience = $audiences[0];
            $signer = new Sha256;
            $verificationKey = InMemory::plainText($publicKeyPem);
            (new Validator)->assert(
                $token,
                new SignedWith($signer, $verificationKey),
                new StrictValidAt($this->clock),
                new IssuedBy($this->issuer),
                new PermittedFor($audience),
            );

            $jti = $token->claims()->get('jti');
            $subject = $token->claims()->get('sub');
            $scopeClaim = $token->claims()->get('scope');

            if (! is_string($jti)
                || $jti === ''
                || ! is_string($subject)
                || $subject === ''
                || ! is_string($scopeClaim)
                || preg_match('/\A\S+(?: \S+)*\z/', $scopeClaim) !== 1) {
                throw new InvalidJwtException;
            }

            $scopes = explode(' ', $scopeClaim);
            $accessToken = AccessToken::query()
                ->where('jti_hash', hash('sha256', $jti))
                ->first();
            $client = $accessToken === null
                ? null
                : OAuthClient::query()->whereKey($accessToken->client_id)->first();
            $user = $accessToken === null
                ? null
                : DB::table('users')
                    ->where('id', $accessToken->user_id)
                    ->where('uuid', $subject)
                    ->first();

            if ($accessToken === null
                || ! $accessToken->isUsable()
                || $client === null
                || $client->isRevoked()
                || $client->client_id !== $audience
                || $user === null
                || $accessToken->scopes !== $scopes) {
                throw new InvalidJwtException;
            }

            $family = TokenFamily::query()
                ->where('refresh_family_id', $accessToken->refresh_family_id)
                ->where('client_id', $accessToken->client_id)
                ->where('user_id', $accessToken->user_id)
                ->whereNull('revoked_at')
                ->first();

            if ($family === null) {
                throw new InvalidJwtException;
            }

            return new ValidatedAccessToken($jti, $audience, $subject, $scopes);
        } catch (InvalidJwtException $exception) {
            throw $exception;
        } catch (Throwable) {
            throw new InvalidJwtException;
        }
    }

    public function validateIdTokenHint(string $jwt, string $clientId): string
    {
        try {
            if ($jwt === '' || strlen($jwt) > self::MAX_TOKEN_LENGTH || $clientId === '') {
                throw new InvalidJwtException;
            }

            $token = (new Parser(new JoseEncoder))->parse($jwt);

            if (! $token instanceof UnencryptedToken) {
                throw new InvalidJwtException;
            }

            $kid = $token->headers()->get('kid');

            if (! is_string($kid) || preg_match(self::KID_PATTERN, $kid) !== 1) {
                throw new InvalidJwtException;
            }

            $publicKey = $this->keyService->publicKey($kid);
            $publicKeyDetails = openssl_pkey_get_details($publicKey);
            $publicKeyPem = is_array($publicKeyDetails) ? ($publicKeyDetails['key'] ?? null) : null;

            if (! is_string($publicKeyPem) || $publicKeyPem === '') {
                throw new InvalidJwtException;
            }

            $audiences = $token->claims()->get('aud');

            if (! is_array($audiences) || $audiences !== [$clientId]) {
                throw new InvalidJwtException;
            }

            (new Validator)->assert(
                $token,
                new SignedWith(new Sha256, InMemory::plainText($publicKeyPem)),
                new IssuedBy($this->issuer),
                new PermittedFor($clientId),
            );

            $subject = $token->claims()->get('sub');
            $tokenType = $token->claims()->get('token_type');
            $issuedAt = $this->numericDate($token->claims()->get('iat'));
            $expiresAt = $this->numericDate($token->claims()->get('exp'));
            $notBefore = $this->numericDate($token->claims()->get('nbf'));
            $now = $this->clock->now()->getTimestamp();

            // id_token_hint validation: small clock-skew allowances on iat/nbf
            // (60s) are standard. The 600s exp grace is intentional and
            // independent of `prompt`: OIDC permits an id_token_hint slightly
            // past expiry (e.g. a recently expired session hint), while
            // signature, issuer, audience, and subject binding are still
            // strictly verified here. Never raise this to accept long-dead
            // hints.
            if ($tokenType !== 'id_token'
                || ! is_string($subject)
                || $subject === ''
                || $issuedAt === null
                || $expiresAt === null
                || ($token->claims()->has('nbf') && $notBefore === null)
                || $issuedAt > $now + 60
                || ($notBefore !== null && $notBefore > $now + 60)
                || $expiresAt <= $issuedAt
                || $expiresAt < $now - 600) {
                throw new InvalidJwtException;
            }

            return $subject;
        } catch (InvalidJwtException $exception) {
            throw $exception;
        } catch (Throwable) {
            throw new InvalidJwtException;
        }
    }

    private function numericDate(mixed $value): ?int
    {
        if ($value instanceof DateTimeImmutable) {
            return $value->getTimestamp();
        }

        return is_int($value) ? $value : null;
    }

    public function issueIdToken(
        string $subject,
        string $audience,
        ?string $nonce,
        ?int $authTime = null,
    ): string {
        if ($subject === '' || $audience === '' || ($nonce !== null && $nonce === '')) {
            throw new InvalidArgumentException('ID token subject, audience, and nonce cannot be empty.');
        }

        if ($authTime !== null && ($authTime < 1 || $authTime > $this->clock->now()->getTimestamp() + 60)) {
            throw new InvalidArgumentException('The ID token authentication time is invalid.');
        }

        $key = $this->keyService->activeKey();

        if (! openssl_pkey_export($key->privateKey, $privateKeyPem)
            || ! is_string($privateKeyPem)
            || $privateKeyPem === '') {
            throw new KeyStorageException;
        }

        return $this->facade->issue(
            new Sha256,
            InMemory::plainText($privateKeyPem),
            function (JwtBuilder $builder, DateTimeImmutable $now) use (
                $subject,
                $audience,
                $nonce,
                $authTime,
                $key,
            ): JwtBuilder {
                $builder = $builder
                    ->issuedBy($this->issuer)
                    ->permittedFor($audience)
                    ->relatedTo($subject)
                    ->withClaim('token_type', 'id_token')
                    ->expiresAt($now->modify('+5 minutes'))
                    ->withHeader('kid', $key->kid);

                if ($nonce !== null) {
                    $builder = $builder->withClaim('nonce', $nonce);
                }

                if ($authTime !== null) {
                    $builder = $builder->withClaim('auth_time', $authTime);
                }

                return $builder;
            },
        )->toString();
    }
}
