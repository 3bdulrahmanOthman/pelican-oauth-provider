<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Support;

use Carbon\Carbon;
use DateInterval;
use DateTimeImmutable;
use Defuse\Crypto\Crypto;
use Defuse\Crypto\Key;
use Illuminate\Support\Facades\Date;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\CryptKeyInterface;
use League\OAuth2\Server\Entities\UserEntityInterface;
use Nyholm\Psr7\Response;
use Nyholm\Psr7\ServerRequest;
use PanelAuth\OAuthProvider\Grant\SecureAuthCodeGrant;
use PanelAuth\OAuthProvider\Grant\SecureRefreshTokenGrant;
use PanelAuth\OAuthProvider\Repositories\AccessTokenRepository;
use PanelAuth\OAuthProvider\Repositories\AuthCodeRepository;
use PanelAuth\OAuthProvider\Repositories\ClientRepository;
use PanelAuth\OAuthProvider\Repositories\RefreshTokenRepository;
use PanelAuth\OAuthProvider\Repositories\ScopeRepository;
use PanelAuth\OAuthProvider\Services\OAuthClientSecret;
use PanelAuth\OAuthProvider\Services\OAuthContext;
use PanelAuth\OAuthProvider\Services\OAuthReplayRevocationService;
use PanelAuth\OAuthProvider\Services\OAuthTokenExchange;
use PanelAuth\OAuthProvider\Services\PkceValidator;
use PanelAuth\OAuthProvider\Services\RedirectUriValidator;
use PanelAuth\OAuthProvider\Services\ScopeRegistry;
use PanelAuth\OAuthProvider\Services\TokenFamilyService;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

abstract class LeagueServerTestCase extends DatabaseTestCase
{
    protected OAuthContext $context;

    protected OAuthTokenExchange $exchange;

    protected AuthorizationServer $server;

    protected ClientRepository $clientRepository;

    protected ScopeRepository $scopeRepository;

    protected AuthCodeRepository $authCodeRepository;

    protected AccessTokenRepository $accessTokenRepository;

    protected RefreshTokenRepository $refreshTokenRepository;

    protected Key $encryptionKey;

    protected function setUp(): void
    {
        parent::setUp();

        Carbon::setTestNow(new DateTimeImmutable);

        $this->context = new OAuthContext;
        $tokenFamilies = new TokenFamilyService;
        $this->exchange = new OAuthTokenExchange($this->context, new OAuthReplayRevocationService($tokenFamilies));
        $this->clientRepository = new ClientRepository(new OAuthClientSecret, new RedirectUriValidator, true);
        $this->scopeRepository = new ScopeRepository(new ScopeRegistry);
        $this->authCodeRepository = new AuthCodeRepository($this->context);
        $this->accessTokenRepository = new AccessTokenRepository($this->context, 'https://panel.example', $tokenFamilies);
        $this->refreshTokenRepository = new RefreshTokenRepository($this->context, $tokenFamilies);

        $privateKey = openssl_pkey_new([
            'private_key_bits' => 2048,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);
        self::assertNotFalse($privateKey);
        self::assertTrue(openssl_pkey_export($privateKey, $privateKeyContents));

        $cryptKey = new class($privateKeyContents) implements CryptKeyInterface
        {
            public function __construct(private readonly string $contents) {}

            public function getKeyPath(): string
            {
                return 'in-memory-test-key';
            }

            public function getPassPhrase(): ?string
            {
                return null;
            }

            public function getKeyContents(): string
            {
                return $this->contents;
            }
        };

        $this->encryptionKey = Key::createNewRandomKey();
        $this->server = new AuthorizationServer(
            $this->clientRepository,
            $this->accessTokenRepository,
            $this->scopeRepository,
            $cryptKey,
            $this->encryptionKey,
        );
        $this->server->enableGrantType(
            new SecureAuthCodeGrant(
                $this->authCodeRepository,
                $this->refreshTokenRepository,
                new DateInterval('PT60S'),
                new RedirectUriValidator,
                new PkceValidator,
            ),
            new DateInterval('PT1H'),
        );
        $this->server->enableGrantType(
            new SecureRefreshTokenGrant($this->refreshTokenRepository),
            new DateInterval('PT1H'),
        );
    }

    /** @param array<string, string> $query */
    protected function authorizationRequest(array $query): ServerRequestInterface
    {
        return new ServerRequest('GET', 'https://panel.example/oauth/authorize?'.http_build_query($query));
    }

    /** @param array<string, string> $parameters */
    protected function tokenRequest(array $parameters): ServerRequestInterface
    {
        $body = http_build_query($parameters);
        parse_str($body, $parsedBody);

        return (new ServerRequest(
            'POST',
            'https://panel.example/oauth/token',
            ['Content-Type' => 'application/x-www-form-urlencoded'],
            $body,
        ))->withParsedBody($parsedBody);
    }

    /** @param array<string, string> $overrides */
    protected function issueAuthorizationCode(object $client, string $userUuid, array $overrides = []): string
    {
        $query = array_merge([
            'client_id' => $client->client_id,
            'response_type' => 'code',
            'redirect_uri' => 'https://client.example/callback',
            'scope' => 'openid profile',
            'state' => 'state-value',
            'code_challenge' => $this->codeChallenge(str_repeat('a', 43)),
            'code_challenge_method' => 'S256',
        ], $overrides);

        $authorization = $this->server->validateAuthorizationRequest($this->authorizationRequest($query));
        $authorization->setUser(new class($userUuid) implements UserEntityInterface
        {
            public function __construct(private readonly string $identifier) {}

            public function getIdentifier(): string
            {
                return $this->identifier;
            }
        });
        $authorization->setAuthorizationApproved(true);
        $this->context->setAuthorizationRequestMetadata('nonce-value', DateTimeImmutable::createFromInterface(Date::now()));

        $response = $this->server->completeAuthorizationRequest($authorization, new Response);
        parse_str((string) parse_url($response->getHeaderLine('Location'), PHP_URL_QUERY), $parameters);

        return $parameters['code'];
    }

    protected function codeChallenge(string $verifier): string
    {
        return rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');
    }

    /** @param array<string, string> $overrides */
    protected function authorizationCodeTokenRequest(object $client, string $code, array $overrides = []): ServerRequestInterface
    {
        return $this->tokenRequest(array_merge([
            'grant_type' => 'authorization_code',
            'client_id' => $client->client_id,
            'client_secret' => str_repeat('s', 43),
            'code' => $code,
            'redirect_uri' => 'https://client.example/callback',
            'code_verifier' => str_repeat('a', 43),
        ], $overrides));
    }

    protected function respondToTokenRequest(ServerRequestInterface $request): ResponseInterface
    {
        return $this->exchange->run(fn (): ResponseInterface => $this->server->respondToAccessTokenRequest(
            $request,
            new Response,
        ));
    }

    /** @return array<string, mixed> */
    protected function responsePayload(ResponseInterface $response): array
    {
        return json_decode((string) $response->getBody(), true, 512, JSON_THROW_ON_ERROR);
    }

    protected function withExpiredPayload(string $credential): string
    {
        $payload = json_decode(Crypto::decrypt($credential, $this->encryptionKey), true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($payload);
        $payload['expire_time'] = time() - 1;

        return Crypto::encrypt(json_encode($payload, JSON_THROW_ON_ERROR), $this->encryptionKey);
    }
}
