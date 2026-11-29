<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Providers;

use Illuminate\Contracts\Container\Container;
use Illuminate\Support\ServiceProvider;
use InvalidArgumentException;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\AuthCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use PanelAuth\OAuthProvider\Contracts\KeyEncryptor;
use PanelAuth\OAuthProvider\Encryption\LaravelKeyEncryptor;
use PanelAuth\OAuthProvider\Repositories\AccessTokenRepository;
use PanelAuth\OAuthProvider\Repositories\AuthCodeRepository;
use PanelAuth\OAuthProvider\Repositories\ClientRepository;
use PanelAuth\OAuthProvider\Repositories\RefreshTokenRepository;
use PanelAuth\OAuthProvider\Repositories\ScopeRepository;
use PanelAuth\OAuthProvider\ResponseTypes\OidcBearerTokenResponse;
use PanelAuth\OAuthProvider\Services\EncryptedKeyStore;
use PanelAuth\OAuthProvider\Services\JwtKeyService;
use PanelAuth\OAuthProvider\Services\JwtTokenService;
use PanelAuth\OAuthProvider\Services\OAuthClientSecret;
use PanelAuth\OAuthProvider\Services\OAuthContext;
use PanelAuth\OAuthProvider\Services\OAuthTokenExchange;
use PanelAuth\OAuthProvider\Services\RedirectUriValidator;
use PanelAuth\OAuthProvider\Services\TokenFamilyService;

final class OAuthProviderServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->app->singleton(KeyEncryptor::class, LaravelKeyEncryptor::class);
        $this->app->scoped(OAuthContext::class);
        $this->app->scoped(OAuthTokenExchange::class);
        $this->app->bind(ClientRepositoryInterface::class, function (Container $app): ClientRepository {
            $allowLoopbackHttp = data_get($app->make('config'), 'oauth-provider.allow_loopback_http', false);

            if (! is_bool($allowLoopbackHttp)) {
                throw new InvalidArgumentException('The OAuth provider loopback redirect configuration must be a boolean.');
            }

            return new ClientRepository(
                $app->make(OAuthClientSecret::class),
                $app->make(RedirectUriValidator::class),
                $allowLoopbackHttp,
            );
        });
        $this->app->bind(ScopeRepositoryInterface::class, ScopeRepository::class);
        $this->app->bind(AuthCodeRepositoryInterface::class, AuthCodeRepository::class);
        $this->app->bind(RefreshTokenRepositoryInterface::class, RefreshTokenRepository::class);
        $this->app->bind(AccessTokenRepositoryInterface::class, AccessTokenRepository::class);
        $this->app->bind(AccessTokenRepository::class, function (Container $app): AccessTokenRepository {
            $issuer = data_get($app->make('config'), 'oauth-provider.issuer');

            if (! is_string($issuer) || $issuer === '') {
                throw new InvalidArgumentException('The OAuth provider issuer must be a non-empty string.');
            }

            return new AccessTokenRepository(
                $app->make(OAuthContext::class),
                $issuer,
                $app->make(TokenFamilyService::class),
                $app->make(JwtKeyService::class),
            );
        });

        $this->app->singleton(JwtKeyService::class, function (Container $app): JwtKeyService {
            $retentionSeconds = data_get(
                $app->make('config'),
                'oauth-provider.signing_keys.retention_seconds',
                7200,
            );

            if (! is_int($retentionSeconds)) {
                throw new InvalidArgumentException('The OAuth provider signing key retention configuration is invalid.');
            }

            return new JwtKeyService($app->make(EncryptedKeyStore::class), $retentionSeconds);
        });
        $this->app->bind(JwtTokenService::class, function (Container $app): JwtTokenService {
            $issuer = data_get($app->make('config'), 'oauth-provider.issuer');

            if (! is_string($issuer) || $issuer === '') {
                throw new InvalidArgumentException('The OAuth provider issuer must be a non-empty string.');
            }

            return new JwtTokenService($issuer, $app->make(JwtKeyService::class));
        });
        $this->app->bind(OidcBearerTokenResponse::class, function (Container $app): OidcBearerTokenResponse {
            return new OidcBearerTokenResponse(
                $app->make(OAuthContext::class),
                $app->make(JwtTokenService::class),
            );
        });

        $this->app->singleton(EncryptedKeyStore::class, function (Container $app): EncryptedKeyStore {
            $config = $app->make('config');
            $directory = data_get($config, 'oauth-provider.signing_keys.directory');
            $rsaBits = data_get($config, 'oauth-provider.signing_keys.rsa_bits', 3072);

            if (! is_string($directory) || ! is_int($rsaBits)) {
                throw new InvalidArgumentException('The OAuth provider signing key configuration is invalid.');
            }

            return new EncryptedKeyStore($directory, $app->make(KeyEncryptor::class), $rsaBits);
        });
    }

    public function boot(): void {}
}
