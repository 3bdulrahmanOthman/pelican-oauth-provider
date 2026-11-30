<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Providers;

use Illuminate\Auth\Access\Gate;
use Illuminate\Container\Container;
use Illuminate\Contracts\Auth\Access\Gate as GateContract;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\AuthCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use PanelAuth\OAuthProvider\Exceptions\InvalidRedirectUriException;
use PanelAuth\OAuthProvider\Models\OAuthClient;
use PanelAuth\OAuthProvider\Policies\OAuthClientPolicy;
use PanelAuth\OAuthProvider\Providers\OAuthProviderServiceProvider;
use PanelAuth\OAuthProvider\Repositories\AccessTokenRepository;
use PanelAuth\OAuthProvider\Repositories\AuthCodeRepository;
use PanelAuth\OAuthProvider\Repositories\ClientRepository;
use PanelAuth\OAuthProvider\Repositories\RefreshTokenRepository;
use PanelAuth\OAuthProvider\Repositories\ScopeRepository;
use PanelAuth\OAuthProvider\ResponseTypes\OidcBearerTokenResponse;
use PanelAuth\OAuthProvider\Services\EncryptedKeyStore;
use PanelAuth\OAuthProvider\Services\JwtKeyService;
use PanelAuth\OAuthProvider\Services\JwtTokenService;
use PanelAuth\OAuthProvider\Services\OAuthClientAdministration;
use PanelAuth\OAuthProvider\Services\OAuthContext;
use PanelAuth\OAuthProvider\Services\OAuthTokenExchange;
use PanelAuth\OAuthProvider\Tests\Support\DatabaseTestCase;
use PanelAuth\OAuthProvider\Tests\Support\FakePelicanRole;

final class OAuthProviderServiceProviderTest extends DatabaseTestCase
{
    public function test_it_binds_the_league_repositories_and_exchange_services(): void
    {
        $container = $this->registerProvider();

        self::assertInstanceOf(ClientRepository::class, $container->make(ClientRepositoryInterface::class));
        self::assertInstanceOf(ScopeRepository::class, $container->make(ScopeRepositoryInterface::class));
        self::assertInstanceOf(AuthCodeRepository::class, $container->make(AuthCodeRepositoryInterface::class));
        self::assertInstanceOf(AccessTokenRepository::class, $container->make(AccessTokenRepositoryInterface::class));
        self::assertInstanceOf(RefreshTokenRepository::class, $container->make(RefreshTokenRepositoryInterface::class));
        self::assertInstanceOf(OAuthTokenExchange::class, $container->make(OAuthTokenExchange::class));
        self::assertInstanceOf(EncryptedKeyStore::class, $container->make(EncryptedKeyStore::class));
    }

    public function test_it_binds_jwt_and_oidc_response_services(): void
    {
        $container = $this->registerProvider();

        self::assertInstanceOf(JwtKeyService::class, $container->make(JwtKeyService::class));
        self::assertInstanceOf(JwtTokenService::class, $container->make(JwtTokenService::class));
        self::assertInstanceOf(OidcBearerTokenResponse::class, $container->make(OidcBearerTokenResponse::class));
    }

    public function test_loopback_http_redirects_require_explicit_provider_configuration(): void
    {
        $client = $this->makeClient([
            'redirect_uris' => ['http://127.0.0.1:8000/callback'],
        ]);
        $defaultRepository = $this->registerProvider()->make(ClientRepositoryInterface::class);
        $developmentRepository = $this->registerProvider(true)->make(ClientRepositoryInterface::class);

        self::assertNull($defaultRepository->getClientEntity($client->client_id));
        self::assertNotNull($developmentRepository->getClientEntity($client->client_id));
    }

    public function test_client_administration_uses_the_configured_loopback_policy(): void
    {
        $defaultAdministration = $this->registerProvider()->make(OAuthClientAdministration::class);
        $developmentAdministration = $this->registerProvider(true)->make(OAuthClientAdministration::class);

        $result = $developmentAdministration->create(
            'Loopback client',
            null,
            false,
            ['http://127.0.0.1:8000/callback'],
            ['openid'],
        );
        self::assertInstanceOf(OAuthClient::class, $result['client']);

        $this->expectException(InvalidRedirectUriException::class);
        $defaultAdministration->create(
            'Loopback client',
            null,
            false,
            ['http://127.0.0.1:8000/callback'],
            ['openid'],
        );
    }

    public function test_repositories_share_one_context_until_the_request_scope_is_reset(): void
    {
        $container = $this->registerProvider();
        $client = $this->makeClient();
        $authorizationCode = $this->makeAuthorizationCode($client->id, $this->insertUser());
        $context = $container->make(OAuthContext::class);
        $repository = $container->make(AuthCodeRepositoryInterface::class);

        self::assertFalse($repository->isAuthCodeRevoked('raw-authorization-code'));
        self::assertSame($authorizationCode->id, $context->authorizationCodeId());
        self::assertSame($context, $container->make(OAuthContext::class));

        $container->forgetScopedInstances();
        $nextRequestContext = $container->make(OAuthContext::class);

        self::assertNotSame($context, $nextRequestContext);
        self::assertNull($nextRequestContext->authorizationCodeId());
    }

    public function test_it_registers_the_client_policy_and_custom_role_permissions(): void
    {
        FakePelicanRole::reset();
        $container = $this->capsule->getContainer();
        $gate = new Gate($container, static fn (): mixed => null);
        $container->instance(GateContract::class, $gate);

        $this->registerProvider();

        self::assertInstanceOf(OAuthClientPolicy::class, $gate->getPolicyFor(OAuthClient::class));
        self::assertSame(
            ['viewList', 'view', 'create', 'update', 'delete'],
            FakePelicanRole::$customPermissions['oauthClient'] ?? null,
        );
        self::assertArrayHasKey('oauthClient', FakePelicanRole::$customModelIcons);
    }

    private function registerProvider(?bool $allowLoopbackHttp = null, int $retentionSeconds = 7200): Container
    {
        $container = $this->capsule->getContainer();
        $config = $container->make('config');
        $oauthConfig = [
            'issuer' => 'https://panel.example',
            'signing_keys' => [
                'directory' => sys_get_temp_dir().'/oauth-provider-test-keys',
                'rsa_bits' => 3072,
                'retention_seconds' => $retentionSeconds,
            ],
        ];

        if ($allowLoopbackHttp !== null) {
            $oauthConfig['allow_loopback_http'] = $allowLoopbackHttp;
        }

        $config['oauth-provider'] = $oauthConfig;
        Container::setInstance($container);

        (new OAuthProviderServiceProvider($container))->register();

        return $container;
    }
}
