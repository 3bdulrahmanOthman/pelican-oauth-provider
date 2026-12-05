<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\ResponseTypes;

use DateTimeImmutable;
use FilesystemIterator;
use Illuminate\Filesystem\Filesystem;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Token\Parser;
use Lcobucci\JWT\UnencryptedToken;
use League\OAuth2\Server\CryptKey;
use Nyholm\Psr7\Response;
use PanelAuth\OAuthProvider\Entities\AccessTokenEntity;
use PanelAuth\OAuthProvider\Entities\ClientEntity;
use PanelAuth\OAuthProvider\Entities\ScopeEntity;
use PanelAuth\OAuthProvider\ResponseTypes\OidcBearerTokenResponse;
use PanelAuth\OAuthProvider\Services\EncryptedKeyStore;
use PanelAuth\OAuthProvider\Services\JwtKeyService;
use PanelAuth\OAuthProvider\Services\JwtTokenService;
use PanelAuth\OAuthProvider\Services\OAuthContext;
use PanelAuth\OAuthProvider\Tests\Support\AuthenticatedTestKeyEncryptor;
use PanelAuth\OAuthProvider\Tests\Support\TestApplication;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use SplFileInfo;

final class OidcBearerTokenResponseTest extends TestCase
{
    private const ISSUER = 'https://panel.example';

    private string $directory;

    private JwtKeyService $keyService;

    private JwtTokenService $jwtService;

    private OAuthContext $context;

    protected function setUp(): void
    {
        $this->directory = sys_get_temp_dir().'/pelican-oauth-provider-oidc-response-'.bin2hex(random_bytes(8));
        $this->keyService = new JwtKeyService(
            new EncryptedKeyStore($this->directory, new AuthenticatedTestKeyEncryptor, 2048, 'oauth-provider:keys', 2, new Filesystem, TestApplication::arrayLocks()),
        );
        $this->jwtService = new JwtTokenService(self::ISSUER, $this->keyService);
        $this->context = new OAuthContext;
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
    }

    #[Test]
    public function an_initial_openid_code_exchange_receives_an_id_token_with_the_nonce(): void
    {
        $this->context->setValidatedAuthorizationCode(1, 'nonce-value');

        $payload = $this->responsePayload(['openid', 'profile']);
        $token = $this->parseToken($payload['id_token']);

        self::assertSame(self::ISSUER, $token->claims()->get('iss'));
        self::assertSame('00000000-0000-4000-8000-000000000001', $token->claims()->get('sub'));
        self::assertSame([str_repeat('a', 43)], $token->claims()->get('aud'));
        self::assertSame('nonce-value', $token->claims()->get('nonce'));
        self::assertFalse($token->claims()->has('auth_time'));
        self::assertSame(300, $token->claims()->get('exp')->getTimestamp() - $token->claims()->get('iat')->getTimestamp());
        self::assertSame('no-store', $this->response->getHeaderLine('cache-control'));
    }

    #[Test]
    public function an_initial_exchange_without_openid_does_not_receive_an_id_token(): void
    {
        $this->context->setValidatedAuthorizationCode(1, null);

        self::assertArrayNotHasKey('id_token', $this->responsePayload(['profile']));
    }

    #[Test]
    public function a_refresh_exchange_never_receives_an_id_token(): void
    {
        $this->context->setValidatedRefreshToken(1, '00000000-0000-4000-8000-000000000001');

        self::assertArrayNotHasKey('id_token', $this->responsePayload(['openid']));
    }

    private Response $response;

    /** @param list<string> $scopes */
    private function responsePayload(array $scopes): array
    {
        $key = $this->keyService->activeKey();
        self::assertTrue(openssl_pkey_export($key->privateKey, $privateKeyPem));
        $accessToken = new AccessTokenEntity(self::ISSUER, $key->kid);
        $accessToken->setPrivateKey(new CryptKey($privateKeyPem, null, false));
        $accessToken->setClient(new ClientEntity(
            str_repeat('a', 43),
            'Test client',
            ['https://client.example/callback'],
            true,
        ));
        $accessToken->setUserIdentifier('00000000-0000-4000-8000-000000000001');
        $accessToken->setIdentifier('raw-access-token-jti');
        $accessToken->setExpiryDateTime(new DateTimeImmutable('+1 hour'));

        foreach ($scopes as $scope) {
            $accessToken->addScope(new ScopeEntity($scope));
        }

        $responseType = new OidcBearerTokenResponse($this->context, $this->jwtService);
        $responseType->setAccessToken($accessToken);
        $this->response = $responseType->generateHttpResponse(new Response);

        return json_decode((string) $this->response->getBody(), true, 512, JSON_THROW_ON_ERROR);
    }

    private function parseToken(string $token): UnencryptedToken
    {
        $parsed = (new Parser(new JoseEncoder))->parse($token);
        self::assertInstanceOf(UnencryptedToken::class, $parsed);

        return $parsed;
    }
}
