<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Support;

use Illuminate\Cache\ArrayStore;
use Illuminate\Cache\CacheManager;
use Illuminate\Cache\CacheServiceProvider;
use Illuminate\Config\Repository;
use Illuminate\Container\Container;
use Illuminate\Contracts\Cache\LockProvider;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Encryption\EncryptionServiceProvider;
use Illuminate\Events\Dispatcher as EventDispatcher;
use Illuminate\Events\EventServiceProvider;
use Illuminate\Filesystem\Filesystem;
use Illuminate\Filesystem\FilesystemServiceProvider;
use Illuminate\Log\LogServiceProvider;
use Illuminate\Support\Facades\Facade;
use Throwable;

/**
 * Minimal bootstrapped Laravel application for isolated (non-Testbench) tests
 * that need real framework services such as the cache lock.
 *
 * It wires the framework's own service providers and cache manager so tests
 * exercise Illuminate's real lock implementations instead of stubs.
 */
final class TestApplication
{
    private static ?Container $app = null;

    private static ?CacheManager $manager = null;

    /**
     * Returns the application cache store as a lock provider.
     */
    public static function locks(): LockProvider
    {
        self::activate();

        $store = self::$manager->store()->getStore();

        return $store instanceof LockProvider
            ? $store
            : throw new \LogicException('The test cache store does not support locks.');
    }

    /**
     * Registers a custom cache driver that wraps a pre-built store and makes
     * it the default store for subsequent resolutions.
     *
     * @param  array<string, mixed>  $cacheConfig
     */
    public static function registerStore(string $driver, string $name, object $store, array $cacheConfig = []): void
    {
        self::activate();

        self::$manager->forgetDriver($name);
        self::$manager->extend($driver, function () use ($store) {
            return new \Illuminate\Cache\Repository($store);
        });

        /** @var Container $app */
        $app = self::$app;
        $config = $app->make(ConfigRepository::class);

        if ($cacheConfig !== []) {
            $config->set('cache.stores.'.$name, array_replace(['driver' => $driver], $cacheConfig));
        } else {
            $config->set('cache.stores.'.$name, ['driver' => $driver]);
        }

        $config->set('cache.default', $name);
    }

    /** @param array<string, mixed> $cacheConfig */
    public static function cacheStore(string $store, array $cacheConfig = []): void
    {
        self::activate();

        /** @var Container $app */
        $app = self::$app;
        $config = $app->make(ConfigRepository::class);
        $config->set('cache.default', $store);
        $config->set('cache.stores', array_replace($config->get('cache.stores', []), $cacheConfig));
        self::$manager->forgetDriver($store);
    }

    private static ?LockProvider $arrayLocks = null;

    /**
     * A process-wide lock provider backed by an in-memory array store.
     *
     * It never touches the global container or facades, so it can be injected
     * into the key store by tests that run on the Testbench or Eloquent-capsule
     * harness.
     */
    public static function arrayLocks(): LockProvider
    {
        return self::$arrayLocks ??= new ArrayStore;
    }

    /**
     * Installs the test application as the framework root (container and
     * facades) the way a booted Laravel application would.
     */
    public static function activate(): void
    {
        self::boot();
        Container::setInstance(self::$app);
        Facade::setFacadeApplication(self::$app);
        Facade::clearResolvedInstances();
    }

    public static function boot(): void
    {
        if (self::$app !== null) {
            return;
        }

        try {
            $base = sys_get_temp_dir().'/oauth-provider-test-app';
            $storage = $base.'/storage';
            $files = new Filesystem;
            $files->ensureDirectoryExists($storage.'/framework/cache/data');
            $files->ensureDirectoryExists($storage.'/framework/views');

            $app = new Container;
            $app->instance('app', $app);
            $app->instance('path.storage', $storage);
            $app->instance('path.base', $base);

            $config = new Repository;
            $config->set([
                'app.name' => 'oauth-provider-tests',
                'app.env' => 'testing',
                'app.url' => 'https://panel.example',
                'app.key' => 'base64:'.base64_encode(str_repeat("\x01", 32)),
                'app.cipher' => 'AES-256-CBC',
                'app.timezone' => 'UTC',
                'app.debug' => true,
                'cache.default' => 'array',
                'cache.stores' => [
                    'array' => ['driver' => 'array', 'serialize' => false],
                    'file' => ['driver' => 'file', 'path' => $storage.'/framework/cache/data', 'lock' => 'file'],
                ],
                'cache.limiter' => null,
            ]);
            $app->instance('config', $config);
            $app->alias('config', ConfigRepository::class);
            foreach ([
                EventServiceProvider::class,
                LogServiceProvider::class,
                EncryptionServiceProvider::class,
                FilesystemServiceProvider::class,
                CacheServiceProvider::class,
            ] as $provider) {
                (new $provider($app))->register();
            }

            if (! $app->bound('events')) {
                $app->instance('events', new EventDispatcher($app));
            }

            self::$manager = $app->make('cache');

            self::$app = $app;
        } catch (Throwable $exception) {
            fwrite(STDERR, 'TestApplication boot failed: '.$exception::class.': '.$exception->getMessage().PHP_EOL);

            throw $exception;
        }
    }
}
