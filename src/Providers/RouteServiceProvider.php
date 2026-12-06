<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Providers;

use App\Http\Middleware\RequireTwoFactorAuthentication;
use Illuminate\Auth\AuthenticationException;
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Foundation\Exceptions\Handler;
use Illuminate\Foundation\Http\Middleware\VerifyCsrfToken;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\ServiceProvider;
use PanelAuth\OAuthProvider\Http\Controllers\AuthorizationController;
use PanelAuth\OAuthProvider\Http\Controllers\ConsentController;
use PanelAuth\OAuthProvider\Http\Controllers\ConsentStylesheetController;
use PanelAuth\OAuthProvider\Http\Controllers\DiscoveryController;
use PanelAuth\OAuthProvider\Http\Controllers\JwksController;
use PanelAuth\OAuthProvider\Http\Controllers\ReauthenticationController;
use PanelAuth\OAuthProvider\Http\Controllers\RevocationController;
use PanelAuth\OAuthProvider\Http\Controllers\TokenController;
use PanelAuth\OAuthProvider\Http\Controllers\UserInfoController;
use PanelAuth\OAuthProvider\Http\Middleware\AddOAuthSecurityHeaders;
use PanelAuth\OAuthProvider\Http\Middleware\BoundOAuthRequest;
use PanelAuth\OAuthProvider\Http\Middleware\CacheOAuthPublicMetadata;
use PanelAuth\OAuthProvider\Http\Middleware\EnsureOAuthProviderEnabled;
use PanelAuth\OAuthProvider\Http\Middleware\PrepareOAuthAuthorization;
use PanelAuth\OAuthProvider\Http\Middleware\PreserveOAuthParameters;
use PanelAuth\OAuthProvider\Http\Middleware\PreventOAuthResponseCaching;
use PanelAuth\OAuthProvider\Http\Middleware\RevalidateOAuthJwks;
use PanelAuth\OAuthProvider\Http\Middleware\ThrottleOAuthRequests;
use PanelAuth\OAuthProvider\Http\Middleware\ValidateOAuthFormRequest;
use PanelAuth\OAuthProvider\Http\OAuthExceptionRenderer;
use PanelAuth\OAuthProvider\Models\OAuthClient;
use PanelAuth\OAuthProvider\Services\Issuer;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\HttpExceptionInterface;
use Throwable;

final class RouteServiceProvider extends ServiceProvider
{
    public function boot(): void
    {
        $issuerPath = config('oauth-provider.enabled') === true
            ? Issuer::fromString(config('oauth-provider.issuer'))->path
            : '';
        $this->registerRateLimiters();
        $this->registerExceptionRenderer();

        Route::middleware([AddOAuthSecurityHeaders::class])
            ->prefix(ltrim($issuerPath, '/'))
            ->group(function (): void {
                Route::middleware([EnsureOAuthProviderEnabled::class])->group(function (): void {
                    Route::get('.well-known/openid-configuration', [DiscoveryController::class, '__invoke'])
                        ->middleware([BoundOAuthRequest::class, 'throttle:oauth-provider-metadata', CacheOAuthPublicMetadata::class])
                        ->name('oauth-provider.discovery');

                    Route::get('oauth/jwks', [JwksController::class, '__invoke'])
                        ->middleware([BoundOAuthRequest::class, 'throttle:oauth-provider-metadata', RevalidateOAuthJwks::class])
                        ->name('oauth-provider.jwks');

                    // Static consent stylesheet. Fixed file, no user input,
                    // publicly cacheable, and only served while the provider
                    // is enabled. It runs under the security-header group but
                    // outside the sensitive no-store middleware.
                    Route::get('oauth/assets/consent.css', ConsentStylesheetController::class)
                        ->middleware(['throttle:oauth-provider-metadata'])
                        ->name('oauth-provider.assets.consent');
                });

                Route::prefix('oauth')
                    ->middleware([PreventOAuthResponseCaching::class, EnsureOAuthProviderEnabled::class])
                    ->group(function (): void {
                        // Intentional CSRF exemption on the authorize endpoint:
                        // OIDC clients (including form_post response_mode
                        // callers) POST cross-site authorization requests that
                        // cannot carry a Pelican session token. The endpoint is
                        // compensated instead by an exact Origin check against
                        // the registered redirect origin in
                        // PrepareOAuthAuthorization, and it never issues a code
                        // or mutates grants - code issuance happens only in the
                        // CSRF-protected consent POST below.
                        Route::match(['GET', 'POST'], 'authorize', [AuthorizationController::class, '__invoke'])
                            ->withoutMiddleware([
                                VerifyCsrfToken::class,
                                'Illuminate\\Foundation\\Http\\Middleware\\PreventRequestForgery',
                                'App\\Http\\Middleware\\PreventRequestForgery',
                            ])
                            ->middleware([
                                BoundOAuthRequest::class,
                                ThrottleOAuthRequests::class.':oauth-provider-authorization-ip',
                                PreserveOAuthParameters::class,
                                'web',
                                PrepareOAuthAuthorization::class,
                                'auth:web',
                                RequireTwoFactorAuthentication::class,
                                'throttle:oauth-provider-authorization',
                            ])
                            ->name('oauth-provider.authorize');

                        Route::match(['GET', 'POST'], 'reauthenticate', [ReauthenticationController::class, '__invoke'])
                            ->middleware([
                                BoundOAuthRequest::class,
                                ThrottleOAuthRequests::class.':oauth-provider-authorization-ip',
                                'web',
                                'auth:web',
                                RequireTwoFactorAuthentication::class,
                                'throttle:oauth-provider-authorization',
                            ])
                            ->name('oauth-provider.reauthenticate');

                        Route::post('consent', [ConsentController::class, '__invoke'])
                            ->middleware([
                                BoundOAuthRequest::class,
                                ThrottleOAuthRequests::class.':oauth-provider-consent-ip',
                                'web',
                                'auth:web',
                                RequireTwoFactorAuthentication::class,
                                'throttle:oauth-provider-consent',
                            ])
                            ->name('oauth-provider.consent');

                        Route::post('token', [TokenController::class, '__invoke'])
                            ->middleware([
                                BoundOAuthRequest::class,
                                ThrottleOAuthRequests::class.':oauth-provider-token-ip',
                                ValidateOAuthFormRequest::class,
                                'throttle:oauth-provider-token',
                            ])
                            ->name('oauth-provider.token');

                        Route::post('revoke', [RevocationController::class, '__invoke'])
                            ->middleware([
                                BoundOAuthRequest::class,
                                ThrottleOAuthRequests::class.':oauth-provider-revocation-ip',
                                ValidateOAuthFormRequest::class,
                                'throttle:oauth-provider-revocation',
                            ])
                            ->name('oauth-provider.revoke');

                        Route::match(['GET', 'POST'], 'userinfo', [UserInfoController::class, '__invoke'])
                            ->middleware([
                                BoundOAuthRequest::class.':empty',
                                'throttle:oauth-provider-userinfo',
                            ])
                            ->name('oauth-provider.userinfo');
                    });
            });
    }

    private function registerExceptionRenderer(): void
    {
        $handler = $this->app->make(ExceptionHandler::class);

        if (! $handler instanceof Handler) {
            return;
        }

        $renderer = $this->app->make(OAuthExceptionRenderer::class);
        $handler->renderable(static function (Throwable $exception, Request $request) use ($renderer): ?Response {
            if (! $request->routeIs('oauth-provider.*')
                || $exception instanceof AuthenticationException
                || $exception instanceof HttpExceptionInterface) {
                return null;
            }

            return $renderer->render($request, $exception);
        });
    }

    private function registerRateLimiters(): void
    {
        RateLimiter::for('oauth-provider-metadata', static fn (Request $request): Limit => Limit::perMinute(120)->by($request->ip()));
        RateLimiter::for('oauth-provider-authorization-ip', static fn (Request $request): Limit => Limit::perMinute(60)->by($request->ip()));
        RateLimiter::for('oauth-provider-authorization', fn (Request $request): Limit => Limit::perMinute(30)->by($this->userKey($request)));
        RateLimiter::for('oauth-provider-consent-ip', static fn (Request $request): Limit => Limit::perMinute(60)->by($request->ip()));
        RateLimiter::for('oauth-provider-consent', fn (Request $request): Limit => Limit::perMinute(20)->by($this->userKey($request)));
        RateLimiter::for('oauth-provider-token-ip', static fn (Request $request): Limit => Limit::perMinute(120)->by($request->ip()));
        RateLimiter::for('oauth-provider-token', fn (Request $request): Limit => $this->clientLimit($request, 20));
        RateLimiter::for('oauth-provider-revocation-ip', static fn (Request $request): Limit => Limit::perMinute(120)->by($request->ip()));
        RateLimiter::for('oauth-provider-revocation', fn (Request $request): Limit => $this->clientLimit($request, 30));
        RateLimiter::for('oauth-provider-userinfo', static fn (Request $request): Limit => Limit::perMinute(60)->by($request->ip()));
    }

    private function userKey(Request $request): string
    {
        $user = $request->user();
        $identifier = $user instanceof Authenticatable ? $user->getAuthIdentifier() : null;

        return is_scalar($identifier) ? (string) $identifier : ($request->ip() ?? 'anonymous');
    }

    private function clientLimit(Request $request, int $attempts): Limit
    {
        $clientId = $this->clientIdentifier($request);
        $registered = $clientId !== null && OAuthClient::query()->where('client_id', $clientId)->exists();
        $clientKey = $registered ? 'client|'.hash('sha256', $clientId) : 'invalid-client';

        return Limit::perMinute($attempts)->by($clientKey.'|'.$request->ip());
    }

    private function clientIdentifier(Request $request): ?string
    {
        $bodyClientId = $request->input('client_id');

        if ($bodyClientId !== null) {
            if (! is_scalar($bodyClientId)) {
                return null;
            }

            $clientId = trim((string) $bodyClientId);

            return $clientId !== '' && strlen($clientId) <= 1024 ? $clientId : null;
        }

        $authorization = $request->header('Authorization');

        if (! is_string($authorization) || preg_match('/\ABasic +(\S+)\z/i', $authorization, $matches) !== 1) {
            return null;
        }

        $decoded = base64_decode($matches[1], true);

        if ($decoded === false || ! str_contains($decoded, ':')) {
            return null;
        }

        [$clientId, $clientSecret] = explode(':', $decoded, 2);
        $clientId = urldecode($clientId);
        $clientSecret = urldecode($clientSecret);

        if ($clientId === '' || strlen($clientId) > 1024 || strlen($clientSecret) > 1024) {
            return null;
        }

        return $clientId;
    }
}
