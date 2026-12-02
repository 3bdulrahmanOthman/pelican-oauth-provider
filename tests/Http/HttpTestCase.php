<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Http;

use App\Models\User;
use Carbon\Carbon;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Filesystem\Filesystem;
use Illuminate\Support\Facades\Facade;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Illuminate\Testing\TestResponse;
use Orchestra\Testbench\TestCase;
use PanelAuth\OAuthProvider\Models\OAuthClient;
use PanelAuth\OAuthProvider\Providers\OAuthProviderServiceProvider;
use PanelAuth\OAuthProvider\Providers\RouteServiceProvider;
use PanelAuth\OAuthProvider\Tests\Support\FakePelicanMfaMiddleware;

abstract class HttpTestCase extends TestCase
{
    protected const CODE_VERIFIER = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~';

    private string $keyDirectory = '';

    private string $defaultTimezone = 'UTC';

    protected string $issuer = 'https://panel.example';

    protected function setUp(): void
    {
        $this->defaultTimezone = date_default_timezone_get();
        $this->keyDirectory = sys_get_temp_dir().'/oauth-provider-http-'.bin2hex(random_bytes(12));

        parent::setUp();

        $this->createSchema();
    }

    protected function tearDown(): void
    {
        FakePelicanMfaMiddleware::$enabled = false;
        Carbon::setTestNow();

        parent::tearDown();

        Facade::clearResolvedInstances();
        date_default_timezone_set($this->defaultTimezone);
        (new Filesystem)->deleteDirectory($this->keyDirectory);
    }

    /** @return list<class-string> */
    protected function getPackageProviders($app): array
    {
        return [OAuthProviderServiceProvider::class, RouteServiceProvider::class];
    }

    protected function defineEnvironment($app): void
    {
        $app['config']->set([
            'app.url' => 'https://panel.example',
            'app.key' => 'base64:'.base64_encode(str_repeat("\x01", 32)),
            'app.timezone' => 'UTC',
            'auth.defaults.guard' => 'web',
            'auth.guards.web.provider' => 'users',
            'auth.providers.users.model' => User::class,
            'cache.default' => 'array',
            'database.default' => 'testing',
            'database.connections.testing' => [
                'driver' => 'sqlite',
                'database' => ':memory:',
                'prefix' => '',
                'foreign_key_constraints' => true,
            ],
            'panel.auth.2fa_required' => 0,
            'queue.default' => 'sync',
            'session.driver' => 'array',
            'oauth-provider' => [
                'enabled' => true,
                'issuer' => $this->issuer,
                'allow_loopback_http' => false,
                'consent_lifetime_seconds' => 600,
                'signing_keys' => [
                    'directory' => $this->keyDirectory,
                    'rsa_bits' => 2048,
                    'retention_seconds' => 7200,
                ],
            ],
        ]);
    }

    protected function defineRoutes($router): void
    {
        $router->get('/login', static fn () => response('Login'))->name('filament.app.auth.login');
        $router->match(['HEAD'], '/login', static fn () => response('Login'))->name('login');
        $router->get('/mfa-required', static fn () => response('MFA required'))->name('test.mfa-required');
    }

    protected function createUser(array $attributes = []): User
    {
        $id = Schema::getConnection()->table('users')->insertGetId(array_merge([
            'uuid' => (string) Str::uuid(),
            'username' => 'user'.Str::random(8),
            'email' => 'user'.Str::random(8).'@example.com',
            'password' => null,
            'language' => 'en',
            'timezone' => 'UTC',
            'mfa_app_secret' => null,
            'mfa_email_enabled' => false,
        ], $attributes));

        return User::query()->findOrFail($id);
    }

    protected function createClient(array $attributes = []): OAuthClient
    {
        return OAuthClient::query()->create(array_merge([
            'client_id' => str_repeat('a', 43),
            'name' => 'HTTP test client',
            'description' => null,
            'confidential' => true,
            'secret' => str_repeat('s', 43),
            'redirect_uris' => ['https://client.example/callback'],
            'scopes' => ['openid', 'profile', 'email'],
        ], $attributes));
    }

    /** @param array<string, mixed> $overrides */
    protected function authorizationUrl(array $overrides = []): string
    {
        $query = array_replace([
            'response_type' => 'code',
            'client_id' => str_repeat('a', 43),
            'redirect_uri' => 'https://client.example/callback',
            'scope' => 'openid profile email',
            'state' => 'client-state',
            'code_challenge' => rtrim(strtr(base64_encode(hash('sha256', self::CODE_VERIFIER, true)), '+/', '-_'), '='),
            'code_challenge_method' => 'S256',
        ], $overrides);

        return '/oauth/authorize?'.http_build_query($query);
    }

    /** @param array<string, mixed> $overrides */
    protected function approveAuthorization(OAuthClient $client, User $user, array $overrides = []): string
    {
        $query = array_replace([
            'response_type' => 'code',
            'client_id' => $client->client_id,
            'redirect_uri' => $client->redirect_uris[0],
            'scope' => implode(' ', $client->scopes),
            'state' => 'client-state',
            'code_challenge' => rtrim(strtr(base64_encode(hash('sha256', self::CODE_VERIFIER, true)), '+/', '-_'), '='),
            'code_challenge_method' => 'S256',
            'nonce' => 'client-nonce',
        ], $overrides);

        $authorization = $this->actingAs($user)->get('/oauth/authorize?'.http_build_query($query));
        $authorization->assertOk();
        $requestId = $authorization->viewData('requestId');
        self::assertIsString($requestId);

        $consent = $this->actingAs($user)->post('/oauth/consent', [
            'request_id' => $requestId,
            'decision' => 'approve',
        ]);
        $consent->assertRedirect();
        $location = $consent->headers->get('Location');
        self::assertIsString($location);
        parse_str((string) parse_url($location, PHP_URL_QUERY), $parameters);
        $code = $parameters['code'] ?? null;
        self::assertIsString($code);

        return $code;
    }

    /** @param array<string, mixed> $overrides */
    protected function issueTokens(OAuthClient $client, User $user, array $overrides = []): TestResponse
    {
        $code = $this->approveAuthorization($client, $user, $overrides);
        $parameters = [
            'grant_type' => 'authorization_code',
            'client_id' => $client->client_id,
            'code' => $code,
            'redirect_uri' => $client->redirect_uris[0],
            'code_verifier' => self::CODE_VERIFIER,
        ];

        if ($client->isConfidential()) {
            $parameters['client_secret'] = str_repeat('s', 43);
        }

        return $this->post('/oauth/token', $parameters);
    }

    private function createSchema(): void
    {
        Schema::create('users', function (Blueprint $table): void {
            $table->increments('id');
            $table->string('uuid', 36)->unique();
            $table->string('username')->unique();
            $table->string('email')->unique();
            $table->string('password')->nullable();
            $table->string('language')->default('en');
            $table->string('timezone')->default('UTC');
            $table->text('mfa_app_secret')->nullable();
            $table->boolean('mfa_email_enabled')->default(false);
        });

        $migrations = [
            '001_create_oauth_provider_clients_table.php',
            '002_create_oauth_provider_authorization_codes_table.php',
            '003_create_oauth_provider_access_tokens_table.php',
            '004_create_oauth_provider_refresh_tokens_table.php',
            '005_create_oauth_provider_token_families_table.php',
        ];

        foreach ($migrations as $migration) {
            $path = dirname(__DIR__, 2).'/database/migrations/'.$migration;
            self::assertFileExists($path);

            $instance = require $path;
            $instance->up();
        }

        if (! class_exists('App\\Http\\Middleware\\RequireTwoFactorAuthentication')) {
            class_alias(FakePelicanMfaMiddleware::class, 'App\\Http\\Middleware\\RequireTwoFactorAuthentication');
        }
    }
}
