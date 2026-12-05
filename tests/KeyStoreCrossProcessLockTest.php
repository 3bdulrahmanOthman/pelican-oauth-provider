<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests;

use FilesystemIterator;
use PHPUnit\Framework\Attributes\RequiresOperatingSystemFamily;
use PHPUnit\Framework\TestCase;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use SplFileInfo;

/**
 * Proves the cache-lock contract across separate PHP processes, not only
 * within one test process. The store under test is a filesystem-backed cache
 * store shared by every child process, so contention is real.
 *
 * The child PHP processes are started with proc_open, which is unavailable on
 * Windows; Linux CI runs this group.
 */
#[RequiresOperatingSystemFamily('Linux')]
final class KeyStoreCrossProcessLockTest extends TestCase
{
    private string $cacheDirectory;

    private string $keyDirectory;

    private string $marker;

    protected function setUp(): void
    {
        if (DIRECTORY_SEPARATOR === '\\') {
            self::markTestSkipped('POSIX-process assertions are exercised on Linux CI.');
        }

        if (! isset($GLOBALS['__oauthProviderComposer'])) {
            self::markTestSkipped('The test bootstrap did not expose a Composer autoloader.');
        }

        $this->cacheDirectory = sys_get_temp_dir().'/oauth-provider-xproc-cache-'.bin2hex(random_bytes(6));
        $this->keyDirectory = sys_get_temp_dir().'/oauth-provider-xproc-keys-'.bin2hex(random_bytes(6));
        $this->marker = sys_get_temp_dir().'/oauth-provider-xproc-'.bin2hex(random_bytes(6)).'.marker';
        mkdir($this->cacheDirectory, 0o700, true);
    }

    protected function tearDown(): void
    {
        if (! isset($this->cacheDirectory)) {
            return;
        }

        $this->removeTree($this->cacheDirectory);

        if (is_dir($this->keyDirectory)) {
            $this->removeTree($this->keyDirectory);
        }

        if (is_file($this->marker)) {
            unlink($this->marker);
        }
    }

    public function test_a_second_process_cannot_enter_the_critical_section_while_the_first_holds_it(): void
    {
        $holder = $this->spawn('hold', 4);
        $this->waitForMarker();

        $started = microtime(true);
        $winner = $this->runChild('probe', 6);
        $elapsed = microtime(true) - $started;

        $holderResult = $this->collect($holder);

        self::assertSame("exclusive\nreleased\n", $holderResult, 'The holder must own the critical section and release it.');
        self::assertSame("exclusive\n", $winner, 'The second process must enter only after the holder released the lock.');
        self::assertGreaterThanOrEqual(1.0, $elapsed, 'The second process must have waited for the real cross-process lock.');
    }

    public function test_a_second_process_fails_closed_when_the_first_process_never_releases(): void
    {
        $holder = $this->spawn('hold', 8);
        $this->waitForMarker();

        $started = microtime(true);
        $probe = $this->runChild('probe', 1);
        $elapsed = microtime(true) - $started;
        $holderResult = $this->collect($holder);

        self::assertSame("exclusive\nreleased\n", $holderResult);
        self::assertSame("locked\n", $probe, 'The probe must fail closed instead of entering the critical section.');
        self::assertGreaterThanOrEqual(0.9, $elapsed);
        self::assertLessThan(3, $elapsed, 'The probe wait must be bounded.');
    }

    /**
     * @return array{process: resource, pipes: array<int, resource>}
     */
    private function spawn(string $mode, int $holdSeconds): array
    {
        return $this->start($mode, $holdSeconds);
    }

    private function runChild(string $mode, int $waitSeconds): string
    {
        $child = $this->start($mode, $waitSeconds);

        return $this->collect($child);
    }

    /**
     * @return array{process: resource, pipes: array<int, resource>}
     */
    private function start(string $mode, int $holdSeconds): array
    {
        $script = $this->childScript();

        $descriptors = [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
        $env = array_merge(getenv(), [
            'OAUTH_PROVIDER_CHILD_AUTOLOAD' => (string) $GLOBALS['__oauthProviderComposer'],
            'OAUTH_PROVIDER_SRC' => dirname(__DIR__).'/src',
            'OAUTH_PROVIDER_XPROC_CACHE' => $this->cacheDirectory,
            'OAUTH_PROVIDER_XPROC_KEYS' => $this->keyDirectory,
            'OAUTH_PROVIDER_XPROC_MARKER' => $this->marker,
        ]);
        $command = [PHP_BINARY, '-d', 'display_errors=stderr', $script, $mode, (string) $holdSeconds];
        $pipes = [];
        $process = proc_open($command, $descriptors, $pipes, dirname(__DIR__), $env);

        if (! is_resource($process)) {
            self::fail('Unable to start the child PHP process.');
        }

        fclose($pipes[0]);

        return ['process' => $process, 'pipes' => $pipes];
    }

    /**
     * @param  array{process: resource, pipes: array<int, resource>}  $child
     */
    private function collect(array $child): string
    {
        $process = $child['process'];
        $stdout = is_resource($child['pipes'][1] ?? null) ? stream_get_contents($child['pipes'][1]) : '';
        $stderr = is_resource($child['pipes'][2] ?? null) ? stream_get_contents($child['pipes'][2]) : '';
        foreach ([1, 2] as $index) {
            if (is_resource($child['pipes'][$index] ?? null)) {
                fclose($child['pipes'][$index]);
            }
        }
        $status = proc_close($process);

        self::assertSame(0, $status, 'Child process failed: '.trim((string) $stderr));

        return (string) $stdout;
    }

    private function waitForMarker(): void
    {
        $deadline = microtime(true) + 5;

        while (! is_file($this->marker)) {
            if (microtime(true) > $deadline) {
                self::fail('The holder process never entered the critical section.');
            }

            usleep(20_000);
        }
    }

    private function childScript(): string
    {
        $script = sys_get_temp_dir().'/oauth-provider-xproc-child-'.bin2hex(random_bytes(6)).'.php';
        $code = $this->childCode();

        if (file_put_contents($script, $code) === false) {
            self::fail('Unable to write the child process script.');
        }

        register_shutdown_function(static function () use ($script): void {
            if (is_file($script)) {
                unlink($script);
            }
        });

        return $script;
    }

    private function childCode(): string
    {
        $template = <<<'CHILD'
<?php

declare(strict_types=1);

require getenv('OAUTH_PROVIDER_CHILD_AUTOLOAD');

spl_autoload_register(static function (string $class): void {
    $prefix = 'PanelAuth\\OAuthProvider\\';
    if (! str_starts_with($class, $prefix)) {
        return;
    }
    $path = getenv('OAUTH_PROVIDER_SRC').'/'.str_replace('\\', '/', substr($class, strlen($prefix))).'.php';
    if (is_file($path)) {
        require $path;
    }
});

use Illuminate\Container\Container as IlluminateContainer;
use Illuminate\Contracts\Cache\LockProvider;
use Illuminate\Foundation\Application;
use Illuminate\Support\Facades\Cache;
use PanelAuth\OAuthProvider\Exceptions\KeyStorageException;
use PanelAuth\OAuthProvider\Services\EncryptedKeyStore;
use PanelAuth\OAuthProvider\Tests\Support\AuthenticatedTestKeyEncryptor;
use PanelAuth\OAuthProvider\Tests\Support\TestApplication;

$mode = $argv[1];
$seconds = (int) $argv[2];

TestApplication::boot();
TestApplication::cacheStore('file', [
    'file' => [
        'driver' => 'file',
        'path' => getenv('OAUTH_PROVIDER_XPROC_CACHE'),
        'lock' => 'file',
    ],
]);

$store = new EncryptedKeyStore(
    getenv('OAUTH_PROVIDER_XPROC_KEYS'),
    new AuthenticatedTestKeyEncryptor,
    2048,
    'oauth-provider:cross-process',
    $seconds,
    new Illuminate\Filesystem\Filesystem,
    TestApplication::locks(),
);

if ($mode === 'hold') {
    $store->withExclusiveLock(static function () use ($seconds): void {
        touch(getenv('OAUTH_PROVIDER_XPROC_MARKER'));
        sleep($seconds);
        echo "exclusive\n";
    });
    echo "released\n";

    exit(0);
}

try {
    $store->withExclusiveLock(static function (): void {
        echo "exclusive\n";
    });
} catch (KeyStorageException) {
    echo "locked\n";
}

exit(0);
CHILD;

        return $template;
    }

    private function removeTree(string $directory): void
    {
        $iterator = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($directory, FilesystemIterator::SKIP_DOTS),
            RecursiveIteratorIterator::CHILD_FIRST,
        );

        /** @var SplFileInfo $file */
        foreach ($iterator as $file) {
            $file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
        }

        rmdir($directory);
    }
}
