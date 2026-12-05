<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Providers;

use App\Models\Role;
use DateInterval;
use Illuminate\Auth\Events\CurrentDeviceLogout;
use Illuminate\Auth\Events\Login;
use Illuminate\Auth\Events\Logout;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Contracts\Auth\Access\Gate;
use Illuminate\Contracts\Auth\Middleware\AuthenticatesRequests;
use Illuminate\Contracts\Container\Container;
use Illuminate\Contracts\Http\Kernel as HttpKernel;
use Illuminate\Contracts\View\Factory;
use Illuminate\Foundation\Http\Kernel;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\ServiceProvider;
use InvalidArgumentException;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\AuthCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use PanelAuth\OAuthProvider\Console\Commands\InvalidateGrantsCommand;
use PanelAuth\OAuthProvider\Console\Commands\KeysCommand;
use PanelAuth\OAuthProvider\Console\Commands\PruneCommand;
use PanelAuth\OAuthProvider\Console\Commands\ReencryptSigningKeysCommand;
use PanelAuth\OAuthProvider\Contracts\KeyEncryptor;
use PanelAuth\OAuthProvider\Encryption\LaravelKeyEncryptor;
use PanelAuth\OAuthProvider\Grant\SecureAuthCodeGrant;
use PanelAuth\OAuthProvider\Grant\SecureRefreshTokenGrant;
use PanelAuth\OAuthProvider\Http\Middleware\PrepareOAuthAuthorization;
use PanelAuth\OAuthProvider\Http\Psr7HttpAdapter;
use PanelAuth\OAuthProvider\Models\OAuthClient;
use PanelAuth\OAuthProvider\Policies\OAuthClientPolicy;
use PanelAuth\OAuthProvider\Repositories\AccessTokenRepository;
use PanelAuth\OAuthProvider\Repositories\AuthCodeRepository;
use PanelAuth\OAuthProvider\Repositories\ClientRepository;
use PanelAuth\OAuthProvider\Repositories\RefreshTokenRepository;
use PanelAuth\OAuthProvider\Repositories\ScopeRepository;
use PanelAuth\OAuthProvider\ResponseTypes\OidcBearerTokenResponse;
use PanelAuth\OAuthProvider\Services\CredentialPruner;
use PanelAuth\OAuthProvider\Services\EncryptedKeyStore;
use PanelAuth\OAuthProvider\Services\Issuer;
use PanelAuth\OAuthProvider\Services\JwtKeyService;
use PanelAuth\OAuthProvider\Services\JwtTokenService;
use PanelAuth\OAuthProvider\Services\LeaguePayloadKey;
use PanelAuth\OAuthProvider\Services\OAuthAuthenticationTime;
use PanelAuth\OAuthProvider\Services\OAuthClientAdministration;
use PanelAuth\OAuthProvider\Services\OAuthClientSecret;
use PanelAuth\OAuthProvider\Services\OAuthContext;
use PanelAuth\OAuthProvider\Services\OAuthReplayRevocationService;
use PanelAuth\OAuthProvider\Services\OAuthTokenExchange;
use PanelAuth\OAuthProvider\Services\PkceValidator;
use PanelAuth\OAuthProvider\Services\RedirectUriValidator;
use PanelAuth\OAuthProvider\Services\ScopeRegistry;
use PanelAuth\OAuthProvider\Services\TokenFamilyService;
use RuntimeException;

final class OAuthProviderServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->app->singleton(Issuer::class, static fn (Container $app): Issuer => Issuer::fromString(
            data_get($app->make('config'), 'oauth-provider.issuer'),
        ));
        $this->app->singleton(KeyEncryptor::class, LaravelKeyEncryptor::class);
        $this->app->singleton(LeaguePayloadKey::class, static fn (Container $app): LeaguePayloadKey => LeaguePayloadKey::fromApplicationKey(
            data_get($app->make('config'), 'app.key'),
        ));
        $this->app->singleton(OAuthAuthenticationTime::class);
        $this->app->scoped(OAuthContext::class);
        $this->app->scoped(OAuthTokenExchange::class);
        $this->app->singleton(Psr7HttpAdapter::class);
        $this->app->scoped(AuthorizationServer::class, fn (Container $app): AuthorizationServer => $this->createAuthorizationServer($app));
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
        $this->app->bind(OAuthClientAdministration::class, function (Container $app): OAuthClientAdministration {
            $allowLoopbackHttp = data_get($app->make('config'), 'oauth-provider.allow_loopback_http', false);

            if (! is_bool($allowLoopbackHttp)) {
                throw new InvalidArgumentException('The OAuth provider loopback redirect configuration must be a boolean.');
            }

            return new OAuthClientAdministration(
                $app->make(OAuthClientSecret::class),
                $app->make(RedirectUriValidator::class),
                $app->make(ScopeRegistry::class),
                new OAuthReplayRevocationService($app->make(TokenFamilyService::class)),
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
            $lockName = data_get($config, 'oauth-provider.signing_keys.lock', 'oauth-provider:signing-keys');
            $lockWaitSeconds = data_get($config, 'oauth-provider.signing_keys.lock_wait_seconds', 10);

            if (! is_string($directory)
                || ! is_int($rsaBits)
                || ! is_string($lockName)
                || ! is_int($lockWaitSeconds)) {
                throw new InvalidArgumentException('The OAuth provider signing key configuration is invalid.');
            }

            return new EncryptedKeyStore(
                $directory,
                $app->make(KeyEncryptor::class),
                $rsaBits,
                $lockName,
                $lockWaitSeconds,
            );
        });

        $this->app->bind(CredentialPruner::class, function (Container $app): CredentialPruner {
            $graceSeconds = data_get($app->make('config'), 'oauth-provider.pruning.grace_seconds', 86400);

            if (! is_int($graceSeconds) || $graceSeconds < 0) {
                throw new InvalidArgumentException('The OAuth provider pruning grace configuration is invalid.');
            }

            return new CredentialPruner($app->make(JwtKeyService::class), $graceSeconds);
        });

        if ($this->app->bound(Gate::class)) {
            $this->app->make(Gate::class)->policy(OAuthClient::class, OAuthClientPolicy::class);
        }

        if (class_exists(Role::class)) {
            Role::registerCustomDefaultPermissions('oauthClient');
            Role::registerCustomModelIcon('oauthClient', 'tabler-key');
        }
    }

    private function createAuthorizationServer(Container $app): AuthorizationServer
    {
        $payloadEncryptionKey = $app->make(LeaguePayloadKey::class)->key();
        $activeKey = $app->make(JwtKeyService::class)->activeKey();

        if (! openssl_pkey_export($activeKey->privateKey, $privateKey)
            || ! is_string($privateKey)
            || $privateKey === '') {
            throw new RuntimeException('The OAuth provider could not prepare its signing key.');
        }

        $server = new AuthorizationServer(
            $app->make(ClientRepositoryInterface::class),
            $app->make(AccessTokenRepositoryInterface::class),
            $app->make(ScopeRepositoryInterface::class),
            new CryptKey($privateKey),
            $app->make(LeaguePayloadKey::class)->key(),
            $app->make(OidcBearerTokenResponse::class),
        );

        $server->enableGrantType(
            new SecureAuthCodeGrant(
                $app->make(AuthCodeRepositoryInterface::class),
                $app->make(RefreshTokenRepositoryInterface::class),
                new DateInterval('PT60S'),
                $app->make(RedirectUriValidator::class),
                $app->make(PkceValidator::class),
            ),
            new DateInterval('PT1H'),
        );
        $server->enableGrantType(
            new SecureRefreshTokenGrant($app->make(RefreshTokenRepositoryInterface::class)),
            new DateInterval('PT1H'),
        );

        return $server;
    }

    public function boot(): void
    {
        $kernel = $this->app->make(HttpKernel::class);

        if ($kernel instanceof Kernel) {
            $kernel->addToMiddlewarePriorityBefore(
                AuthenticatesRequests::class,
                PrepareOAuthAuthorization::class,
            );
        }

        Event::listen(Login::class, [OAuthAuthenticationTime::class, 'login']);
        Event::listen(Logout::class, [OAuthAuthenticationTime::class, 'logout']);
        Event::listen(CurrentDeviceLogout::class, [OAuthAuthenticationTime::class, 'currentDeviceLogout']);

        if ($this->app->runningInConsole()) {
            $this->commands([
                InvalidateGrantsCommand::class,
                KeysCommand::class,
                PruneCommand::class,
                ReencryptSigningKeysCommand::class,
            ]);

            $this->callAfterResolving(Schedule::class, function (Schedule $schedule): void {
                $schedule->command(PruneCommand::class)->daily()->withoutOverlapping();
            });
        }

        $this->app->make(Factory::class)->addNamespace('oauth-provider', __DIR__.'/../../resources/views');
    }
}
