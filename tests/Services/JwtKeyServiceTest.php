<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Services;

use DateTimeImmutable;
use FilesystemIterator;
use Illuminate\Filesystem\Filesystem;
use LogicException;
use OpenSSLAsymmetricKey;
use PanelAuth\OAuthProvider\Exceptions\KeyStorageException;
use PanelAuth\OAuthProvider\Services\EncryptedKeyStore;
use PanelAuth\OAuthProvider\Services\JwtKeyService;
use PanelAuth\OAuthProvider\Tests\Support\AuthenticatedTestKeyEncryptor;
use PanelAuth\OAuthProvider\Tests\Support\FaultInjectingKeyStore;
use PanelAuth\OAuthProvider\Tests\Support\TestApplication;
use PHPUnit\Framework\Attributes\RequiresOperatingSystemFamily;
use PHPUnit\Framework\TestCase;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use SplFileInfo;

final class JwtKeyServiceTest extends TestCase
{
    private string $directory;

    private EncryptedKeyStore $store;

    private JwtKeyService $service;

    protected function setUp(): void
    {
        TestApplication::boot();
        $this->directory = sys_get_temp_dir().'/pelican-oauth-provider-jwt-'.bin2hex(random_bytes(8));
        $this->store = new EncryptedKeyStore($this->directory, new AuthenticatedTestKeyEncryptor, 2048, 'oauth-provider:keys', 2, new Filesystem, TestApplication::arrayLocks());
        $this->service = $this->makeService();
    }

    protected function tearDown(): void
    {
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

    public function test_it_bootstraps_one_encrypted_active_key_and_reuses_it_across_instances(): void
    {
        $activeKey = $this->service->activeKey();

        self::assertMatchesRegularExpression('/\A[A-Za-z0-9_-]{22}\z/', $activeKey->kid);
        self::assertSame(2048, $this->rsaBits($activeKey->privateKey));
        self::assertSame(2048, $this->rsaBits($activeKey->publicKey));

        $keyPath = $this->directory.'/'.$activeKey->kid.'.json';
        $pointerPath = $this->directory.'/active.json';
        $keyContents = (string) file_get_contents($keyPath);
        $pointer = json_decode((string) file_get_contents($pointerPath), true, 512, JSON_THROW_ON_ERROR);

        self::assertFileExists($keyPath);
        self::assertStringNotContainsString('PRIVATE KEY', $keyContents);
        self::assertSame(1, $pointer['version']);
        self::assertSame($activeKey->kid, $pointer['kid']);
        self::assertIsInt($pointer['updated_at']);
        self::assertSame($activeKey->kid, $this->makeService()->activeKey()->kid);
        self::assertSame([$activeKey->kid], array_column($this->service->jwks()['keys'], 'kid'));
        self::assertStringNotContainsString('PRIVATE', json_encode($this->service->jwks(), JSON_THROW_ON_ERROR));
    }

    public function test_rotation_retires_the_previous_key_and_keeps_it_in_jwks(): void
    {
        $previousKid = $this->service->activeKey()->kid;

        $newKid = $this->service->rotate();

        self::assertNotSame($previousKid, $newKid);
        self::assertSame($newKid, $this->service->activeKey()->kid);
        $previousRecord = json_decode(
            (string) file_get_contents($this->directory.'/'.$previousKid.'.json'),
            true,
            512,
            JSON_THROW_ON_ERROR,
        );
        self::assertIsInt($previousRecord['retired_at']);
        self::assertEqualsCanonicalizing([$previousKid, $newKid], array_column($this->service->jwks()['keys'], 'kid'));
        self::assertSame(2048, $this->rsaBits($this->service->publicKey($previousKid)));
    }

    public function test_pruning_keeps_retained_keys_and_never_deletes_the_active_key(): void
    {
        $previousKid = $this->service->activeKey()->kid;
        $activeKid = $this->service->rotate();
        $previousRecord = json_decode(
            (string) file_get_contents($this->directory.'/'.$previousKid.'.json'),
            true,
            512,
            JSON_THROW_ON_ERROR,
        );
        self::assertIsInt($previousRecord['retired_at']);
        $retiredAt = $previousRecord['retired_at'];

        self::assertSame(0, $this->service->prune(new DateTimeImmutable('@'.($retiredAt + 7199))));
        self::assertFileExists($this->directory.'/'.$previousKid.'.json');

        self::assertSame(1, $this->service->prune(new DateTimeImmutable('@'.($retiredAt + 7200))));
        self::assertFileDoesNotExist($this->directory.'/'.$previousKid.'.json');
        self::assertFileExists($this->directory.'/'.$activeKid.'.json');
        self::assertSame([$activeKid], array_column($this->service->jwks()['keys'], 'kid'));
        self::assertSame(0, $this->service->prune(new DateTimeImmutable('@'.($retiredAt + 7200))));
    }

    public function test_it_fails_closed_when_the_active_pointer_is_malformed(): void
    {
        $this->service->activeKey();
        file_put_contents($this->directory.'/active.json', '{not-json');

        $this->expectException(KeyStorageException::class);

        $this->service->activeKey();
    }

    public function test_it_fails_closed_when_the_active_pointer_references_an_unknown_key(): void
    {
        $this->service->activeKey();
        file_put_contents($this->directory.'/active.json', json_encode([
            'version' => 1,
            'kid' => str_repeat('a', 22),
            'updated_at' => time(),
        ], JSON_THROW_ON_ERROR));

        $this->expectException(KeyStorageException::class);

        $this->service->activeKey();
    }

    public function test_a_missing_pointer_recovers_the_newest_unretired_key(): void
    {
        $kid = $this->service->activeKey()->kid;
        unlink($this->directory.'/active.json');

        self::assertSame($kid, $this->makeService()->activeKey()->kid);
        self::assertFileExists($this->directory.'/active.json');
    }

    public function test_it_retires_an_orphan_created_before_the_active_pointer_switch(): void
    {
        $activeKid = $this->service->activeKey()->kid;
        $orphanKid = $this->store->create();
        self::assertNull($this->store->record($orphanKid)['retired_at']);

        self::assertSame($activeKid, $this->makeService()->activeKey()->kid);
        self::assertNull($this->store->record($activeKid)['retired_at']);
        self::assertNotNull($this->store->record($orphanKid)['retired_at']);
    }

    public function test_it_retires_the_previous_key_left_unretired_after_the_pointer_switch(): void
    {
        $previousKid = $this->service->activeKey()->kid;
        $activeKid = $this->store->create();
        $this->store->setActiveKeyId($activeKid, time());
        self::assertNull($this->store->record($previousKid)['retired_at']);

        self::assertSame($activeKid, $this->makeService()->activeKey()->kid);
        self::assertNotNull($this->store->record($previousKid)['retired_at']);
        self::assertNull($this->store->record($activeKid)['retired_at']);
    }

    public function test_it_fails_closed_when_a_missing_pointer_has_indistinguishable_unretired_candidates(): void
    {
        $firstKid = $this->service->activeKey()->kid;
        $secondKid = $this->store->create();
        $this->setCreatedAt($firstKid, 1_800_000_000);
        $this->setCreatedAt($secondKid, 1_800_000_000);
        unlink($this->directory.'/active.json');

        $this->expectException(KeyStorageException::class);

        $this->makeService()->activeKey();
    }

    public function test_pruning_reconciles_and_removes_an_orphan_after_retention(): void
    {
        $activeKid = $this->service->activeKey()->kid;
        $orphanKid = $this->store->create();
        $now = new DateTimeImmutable('@'.(time() + 7200));

        self::assertSame(1, $this->service->prune($now));
        self::assertFileDoesNotExist($this->directory.'/'.$orphanKid.'.json');
        self::assertFileExists($this->directory.'/'.$activeKid.'.json');
        self::assertSame($activeKid, $this->service->activeKey()->kid);
    }

    public function test_jwks_export_runs_inside_the_exclusive_key_store_lock(): void
    {
        $store = new FaultInjectingKeyStore($this->store);
        $service = new JwtKeyService($store);
        $activeKid = $service->activeKey()->kid;

        try {
            $jwks = $service->jwks();
        } catch (LogicException $exception) {
            self::fail('JWKS export ran without the exclusive key-store lock: '.$exception->getMessage());
        }

        self::assertSame([$activeKid], array_column($jwks['keys'], 'kid'));
        self::assertFalse($store->lockHeld());
    }

    #[RequiresOperatingSystemFamily('Linux')]
    public function test_rotation_uses_the_external_cache_lock_without_a_lock_file(): void
    {
        $activeKid = $this->service->activeKey()->kid;
        $watchedLock = TestApplication::arrayLocks()->lock('oauth-provider:keys', 600);
        self::assertTrue($watchedLock->get());
        $started = microtime(true);

        try {
            $this->makeService(7200)->rotate();
            self::fail('A held lock behind the external cache lock did not block key rotation.');
        } catch (KeyStorageException) {
        } finally {
            $watchedLock->release();
        }

        self::assertGreaterThanOrEqual(1.9, microtime(true) - $started);
        self::assertFileDoesNotExist($this->directory.'/.lock');
        self::assertSame([$activeKid], array_column($this->store->records(), 'kid'), 'A blocked rotation must not create a new key.');
        $probe = TestApplication::arrayLocks()->lock('oauth-provider:keys', 600);
        self::assertTrue((bool) $probe->get(), 'The cache lock must be released before rotation could proceed.');
        $probe->release();
    }

    public function test_a_create_failure_during_rotation_preserves_the_active_key(): void
    {
        $store = new FaultInjectingKeyStore($this->store);
        $service = new JwtKeyService($store);
        $activeKid = $service->activeKey()->kid;
        $store->failOn('create');

        try {
            $service->rotate();
            self::fail('The injected key-creation failure did not occur.');
        } catch (KeyStorageException) {
        }

        $store->failOn(null);
        self::assertSame($activeKid, $service->activeKey()->kid);
        self::assertCount(1, $this->store->records());
        self::assertNull($this->store->record($activeKid)['retired_at']);
    }

    public function test_a_pointer_switch_failure_is_reconciled_without_activating_the_orphan(): void
    {
        $store = new FaultInjectingKeyStore($this->store);
        $service = new JwtKeyService($store);
        $activeKid = $service->activeKey()->kid;
        $store->failOn('setActiveKeyId');

        try {
            $service->rotate();
            self::fail('The injected pointer-switch failure did not occur.');
        } catch (KeyStorageException) {
        }

        $store->failOn(null);
        self::assertSame($activeKid, $service->activeKey()->kid);
        $orphans = array_values(array_filter(
            $this->store->records(),
            static fn (array $record): bool => $record['kid'] !== $activeKid,
        ));
        self::assertCount(1, $orphans);
        self::assertNotNull($orphans[0]['retired_at']);
    }

    public function test_a_retirement_failure_is_reconciled_around_the_new_active_key(): void
    {
        $store = new FaultInjectingKeyStore($this->store);
        $service = new JwtKeyService($store);
        $previousKid = $service->activeKey()->kid;
        $store->failOn('retire');

        try {
            $service->rotate();
            self::fail('The injected retirement failure did not occur.');
        } catch (KeyStorageException) {
        }

        $store->failOn(null);
        $activeKid = $service->activeKey()->kid;
        self::assertNotSame($previousKid, $activeKid);
        self::assertNull($this->store->record($activeKid)['retired_at']);
        self::assertNotNull($this->store->record($previousKid)['retired_at']);
    }

    public function test_it_rejects_a_retention_window_shorter_than_the_token_lifetime_margin(): void
    {
        $this->expectException(KeyStorageException::class);

        $this->makeService(3659);
    }

    public function test_it_uses_restrictive_pointer_permissions_on_posix(): void
    {
        if (DIRECTORY_SEPARATOR === '\\') {
            self::markTestSkipped('POSIX permission bits are not available on Windows.');
        }

        $this->service->activeKey();

        self::assertSame(0o600, fileperms($this->directory.'/active.json') & 0o777);
        self::assertFileDoesNotExist($this->directory.'/.lock');
    }

    private function makeService(int $retentionSeconds = 7200): JwtKeyService
    {
        return new JwtKeyService($this->store, $retentionSeconds);
    }

    private function setCreatedAt(string $kid, int $createdAt): void
    {
        $path = $this->directory.'/'.$kid.'.json';
        $record = json_decode((string) file_get_contents($path), true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($record);
        $record['created_at'] = $createdAt;
        file_put_contents($path, json_encode($record, JSON_THROW_ON_ERROR));
    }

    private function rsaBits(OpenSSLAsymmetricKey $key): int
    {
        $details = openssl_pkey_get_details($key);
        self::assertIsArray($details);
        self::assertIsInt($details['bits']);

        return $details['bits'];
    }
}
