<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests;

use FilesystemIterator;
use Illuminate\Contracts\Cache\LockProvider;
use Illuminate\Filesystem\Filesystem;
use PanelAuth\OAuthProvider\Exceptions\KeyStorageException;
use PanelAuth\OAuthProvider\Services\EncryptedKeyStore;
use PanelAuth\OAuthProvider\Tests\Support\AuthenticatedTestKeyEncryptor;
use PanelAuth\OAuthProvider\Tests\Support\DelayedLockStore;
use PanelAuth\OAuthProvider\Tests\Support\TestApplication;
use PHPUnit\Framework\TestCase;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use RuntimeException;
use SplFileInfo;

final class KeyStoreLockingTest extends TestCase
{
    private string $directory;

    protected function setUp(): void
    {
        TestApplication::activate();
        $this->directory = sys_get_temp_dir().'/oauth-provider-lock-'.bin2hex(random_bytes(8));
    }

    protected function tearDown(): void
    {
        TestApplication::cacheStore('array');

        if (! is_dir($this->directory)) {
            return;
        }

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

    public function test_the_configured_store_supports_cross_process_locking(): void
    {
        $backend = TestApplication::locks();

        self::assertInstanceOf(LockProvider::class, $backend);
        self::assertTrue($backend->lock('oauth-provider:probe', 1)->get(static fn (): bool => true));
    }

    public function test_it_runs_the_complete_critical_section_under_the_cache_lock(): void
    {
        $store = $this->makeStore(2, TestApplication::arrayLocks());
        $observed = [];

        $result = $store->withExclusiveLock(function () use ($store, &$observed): string {
            $observed[] = $this->store()->lock($store->lockName(), 600)->owner();

            return 'completed';
        });

        self::assertSame('completed', $result);
        self::assertCount(1, $observed);
        self::assertNotNull($observed[0], 'The critical section must observe the held lock ownership.');
        self::assertTrue($this->lockIsFree($store), 'The lock must be released after the critical section.');
    }

    public function test_it_releases_the_lock_when_the_critical_section_throws(): void
    {
        $store = $this->makeStore(2, TestApplication::arrayLocks());

        try {
            $store->withExclusiveLock(static function (): void {
                throw new RuntimeException('operation failure');
            });
            self::fail('The critical section exception was swallowed.');
        } catch (RuntimeException) {
        }

        self::assertTrue($this->lockIsFree($store));
        self::assertTrue($store->withExclusiveLock(static fn (): bool => true));
    }

    public function test_it_fails_closed_when_the_lock_is_already_held(): void
    {
        $locks = TestApplication::arrayLocks();
        $store = $this->makeStore(1, $locks);
        $other = $locks->lock($store->lockName(), 600);
        self::assertTrue($other->get());

        $entered = false;

        try {
            $store->withExclusiveLock(static function () use (&$entered): void {
                $entered = true;
            });
            self::fail('A held lock did not fail closed after the bounded wait.');
        } catch (KeyStorageException) {
        } finally {
            $other->release();
        }

        self::assertFalse($entered, 'The unlocked critical section must never run when the lock is held.');
        self::assertTrue($store->withExclusiveLock(static fn (): bool => true));
    }

    public function test_it_polls_a_contended_lock_for_a_bounded_time_and_then_succeeds(): void
    {
        TestApplication::registerStore('delayed', 'delayed', new DelayedLockStore(2));

        $store = $this->makeStore(5, TestApplication::arrayLocks());
        $started = microtime(true);

        self::assertTrue($store->withExclusiveLock(static fn (): bool => true));

        self::assertLessThan(5, microtime(true) - $started, 'The wait must stop as soon as the lock is acquired.');
    }

    public function test_it_fails_closed_after_the_bounded_wait_expires(): void
    {
        // The delayed store must also be resolved through the container branch
        // of acquireLock; otherwise this only proves the injected-array path.
        TestApplication::registerStore('delayed', 'delayed', new DelayedLockStore(1000));

        $store = $this->makeStore(1);
        $started = microtime(true);

        $entered = false;

        try {
            $store->withExclusiveLock(static function () use (&$entered): void {
                $entered = true;
            });
        } catch (KeyStorageException) {
        }

        $elapsed = microtime(true) - $started;
        self::assertFalse($entered, 'The unlocked critical section must never run.');
        self::assertGreaterThanOrEqual(0.9, $elapsed);
        self::assertLessThan(3, $elapsed, 'The wait must be bounded.');
    }

    public function test_it_rejects_a_lock_name_with_control_characters(): void
    {
        $this->expectException(KeyStorageException::class);

        new EncryptedKeyStore(
            $this->directory,
            new AuthenticatedTestKeyEncryptor,
            2048,
            "oauth-provider:\nkeys",
            2,
        );
    }

    public function test_it_requires_a_lock_wait_within_bounds(): void
    {
        $accepted = [];

        foreach ([0, 61] as $wait) {
            try {
                new EncryptedKeyStore(
                    $this->directory,
                    new AuthenticatedTestKeyEncryptor,
                    2048,
                    'oauth-provider:keys',
                    $wait,
                );
                $accepted[] = $wait;
            } catch (KeyStorageException) {
            }
        }

        self::assertSame([], $accepted);
    }

    private function store(): LockProvider
    {
        return TestApplication::locks();
    }

    private function lockIsFree(EncryptedKeyStore $store): bool
    {
        $probe = $this->store()->lock($store->lockName(), 60);
        $free = $probe->get();

        if ($free) {
            $probe->release();
        }

        return $free;
    }

    private function makeStore(int $lockWaitSeconds = 2, ?LockProvider $locks = null): EncryptedKeyStore
    {
        return new EncryptedKeyStore(
            $this->directory,
            new AuthenticatedTestKeyEncryptor,
            2048,
            'oauth-provider:keys',
            $lockWaitSeconds,
            new Filesystem,
            $locks,
        );
    }
}
