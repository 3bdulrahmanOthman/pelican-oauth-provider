<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Services;

use Carbon\Carbon;
use DateTimeImmutable;
use FilesystemIterator;
use Illuminate\Filesystem\Filesystem;
use InvalidArgumentException;
use LogicException;
use PanelAuth\OAuthProvider\Models\AccessToken;
use PanelAuth\OAuthProvider\Models\AuthorizationCode;
use PanelAuth\OAuthProvider\Models\RefreshToken;
use PanelAuth\OAuthProvider\Services\CredentialPruner;
use PanelAuth\OAuthProvider\Services\EncryptedKeyStore;
use PanelAuth\OAuthProvider\Services\JwtKeyService;
use PanelAuth\OAuthProvider\Tests\Support\AuthenticatedTestKeyEncryptor;
use PanelAuth\OAuthProvider\Tests\Support\DatabaseTestCase;
use PanelAuth\OAuthProvider\Tests\Support\TestApplication;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use SplFileInfo;

final class CredentialPrunerTest extends DatabaseTestCase
{
    private string $keyDirectory;

    private EncryptedKeyStore $store;

    private JwtKeyService $keys;

    protected function setUp(): void
    {
        parent::setUp();

        $this->keyDirectory = sys_get_temp_dir().'/pelican-oauth-pruner-'.bin2hex(random_bytes(8));
        $this->store = new EncryptedKeyStore($this->keyDirectory, new AuthenticatedTestKeyEncryptor, 2048, 'oauth-provider:keys', 2, new Filesystem, TestApplication::arrayLocks());
        $this->keys = new JwtKeyService($this->store, 3660);
    }

    protected function tearDown(): void
    {
        if (is_dir($this->keyDirectory)) {
            $iterator = new RecursiveIteratorIterator(
                new RecursiveDirectoryIterator($this->keyDirectory, FilesystemIterator::SKIP_DOTS),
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

            rmdir($this->keyDirectory);
        }

        parent::tearDown();
    }

    public function test_it_deletes_credentials_expired_beyond_the_grace_window(): void
    {
        $clientId = $this->insertClient();
        $userId = $this->insertUser();
        $expired = '2026-11-27 12:00:00';

        $code = $this->makeAuthorizationCode($clientId, $userId, ['expires_at' => $expired]);
        $access = $this->makeAccessToken($clientId, $userId, ['expires_at' => $expired]);
        $refresh = $this->makeRefreshToken($clientId, $userId, ['expires_at' => $expired]);
        $this->ageFamily('00000000-0000-4000-8000-000000000001', $expired);

        $counts = $this->pruner()->prune($this->pruneNow());

        self::assertSame(1, $counts['authorization_codes']);
        self::assertSame(1, $counts['access_tokens']);
        self::assertSame(1, $counts['refresh_tokens']);
        self::assertSame(1, $counts['token_families']);
        self::assertSame(0, $counts['signing_keys']);
        self::assertNull(AuthorizationCode::query()->find($code->id));
        self::assertNull(AccessToken::query()->find($access->id));
        self::assertNull(RefreshToken::query()->find($refresh->id));
    }

    public function test_it_keeps_unexpired_and_recently_expired_credentials(): void
    {
        $clientId = $this->insertClient();
        $userId = $this->insertUser();

        $this->makeAuthorizationCode($clientId, $userId, ['expires_at' => '2026-11-29 12:01:00']);
        $this->makeAccessToken($clientId, $userId, ['expires_at' => '2026-11-29 13:00:00']);
        $this->makeRefreshToken($clientId, $userId, ['expires_at' => '2026-12-29 12:00:00']);
        $this->makeAuthorizationCode($clientId, $userId, ['code' => 'recent-code', 'expires_at' => '2026-11-29 11:00:00']);
        $this->makeAccessToken($clientId, $userId, ['jti' => 'recent-jti', 'expires_at' => '2026-11-29 11:00:00', 'refresh_family_id' => '00000000-0000-4000-8000-000000000002']);
        $this->makeRefreshToken($clientId, $userId, ['token' => 'recent-refresh', 'expires_at' => '2026-11-29 11:00:00', 'refresh_family_id' => '00000000-0000-4000-8000-000000000003']);

        $counts = $this->pruner()->prune($this->pruneNow());

        self::assertSame(0, $counts['authorization_codes']);
        self::assertSame(0, $counts['access_tokens']);
        self::assertSame(0, $counts['refresh_tokens']);
        self::assertSame(0, $counts['token_families']);
        self::assertSame(2, AuthorizationCode::query()->count());
        self::assertSame(2, AccessToken::query()->count());
        self::assertSame(2, RefreshToken::query()->count());
    }

    public function test_it_keeps_revoked_but_unexpired_refresh_tokens_for_replay_detection(): void
    {
        $clientId = $this->insertClient();
        $userId = $this->insertUser();
        $refresh = $this->makeRefreshToken($clientId, $userId, ['expires_at' => '2026-12-29 12:00:00']);
        $refresh->revoke();

        $counts = $this->pruner()->prune($this->pruneNow());

        self::assertSame(0, $counts['refresh_tokens']);
        self::assertNotNull(RefreshToken::query()->find($refresh->id));
    }

    public function test_it_deletes_only_families_with_no_remaining_credentials_and_an_old_update_time(): void
    {
        $clientId = $this->insertClient();
        $userId = $this->insertUser();
        $expired = '2026-11-27 12:00:00';

        $this->makeRefreshToken($clientId, $userId, ['expires_at' => $expired]);
        $this->ageFamily('00000000-0000-4000-8000-000000000001', $expired);

        $this->makeRefreshToken($clientId, $userId, ['token' => 'live-refresh', 'expires_at' => '2026-12-29 12:00:00', 'refresh_family_id' => '00000000-0000-4000-8000-000000000002']);
        $this->ageFamily('00000000-0000-4000-8000-000000000002', $expired);

        $this->makeTokenFamily($clientId, $userId, ['refresh_family_id' => '00000000-0000-4000-8000-000000000003']);
        $this->ageFamily('00000000-0000-4000-8000-000000000003', '2026-11-29 11:30:00');

        $counts = $this->pruner()->prune($this->pruneNow());

        self::assertSame(1, $counts['refresh_tokens']);
        self::assertSame(1, $counts['token_families']);
        self::assertSame(0, $this->familyCount('00000000-0000-4000-8000-000000000001'));
        self::assertSame(1, $this->familyCount('00000000-0000-4000-8000-000000000002'));
        self::assertSame(1, $this->familyCount('00000000-0000-4000-8000-000000000003'));
    }

    public function test_it_keeps_a_family_whose_access_token_is_still_unexpired(): void
    {
        $clientId = $this->insertClient();
        $userId = $this->insertUser();
        $expired = '2026-11-27 12:00:00';

        $this->makeRefreshToken($clientId, $userId, ['expires_at' => $expired]);
        $this->makeAccessToken($clientId, $userId, ['expires_at' => '2026-11-29 13:00:00']);
        $this->ageFamily('00000000-0000-4000-8000-000000000001', $expired);

        $counts = $this->pruner()->prune($this->pruneNow());

        self::assertSame(1, $counts['refresh_tokens']);
        self::assertSame(0, $counts['access_tokens']);
        self::assertSame(0, $counts['token_families']);
        self::assertSame(1, $this->familyCount('00000000-0000-4000-8000-000000000001'));
    }

    public function test_it_prunes_retired_signing_keys_past_retention_but_never_the_active_key(): void
    {
        $firstKid = $this->keys->activeKey()->kid;
        $secondKid = $this->keys->rotate();
        $now = $this->pruneNow();

        $this->ageKeyRecord($firstKid, $now->getTimestamp() - 10000);

        $counts = $this->pruner()->prune($now);

        self::assertSame(1, $counts['signing_keys']);
        self::assertSame([], array_filter($this->store->records(), static fn (array $record): bool => $record['kid'] === $firstKid));
        self::assertSame($secondKid, $this->store->activeKeyId());
        self::assertCount(1, $this->store->records());
    }

    public function test_it_keeps_retired_signing_keys_inside_the_retention_window(): void
    {
        $firstKid = $this->keys->activeKey()->kid;
        $this->keys->rotate();
        $now = $this->pruneNow();

        $this->ageKeyRecord($firstKid, $now->getTimestamp() - 60);

        $counts = $this->pruner()->prune($now);

        self::assertSame(0, $counts['signing_keys']);
        self::assertCount(2, $this->store->records());
    }

    public function test_re_running_pruning_is_safe_and_reports_zero_counts(): void
    {
        $clientId = $this->insertClient();
        $userId = $this->insertUser();
        $expired = '2026-11-27 12:00:00';
        $this->makeRefreshToken($clientId, $userId, ['expires_at' => $expired]);
        $this->ageFamily('00000000-0000-4000-8000-000000000001', $expired);
        $pruner = $this->pruner();

        $first = $pruner->prune($this->pruneNow());
        $second = $pruner->prune($this->pruneNow());

        self::assertSame(1, $first['refresh_tokens']);
        self::assertSame([
            'authorization_codes' => 0,
            'access_tokens' => 0,
            'refresh_tokens' => 0,
            'token_families' => 0,
            'signing_keys' => 0,
        ], $second);
    }

    public function test_it_deletes_expired_credentials_in_bounded_chunks(): void
    {
        $clientId = $this->insertClient();
        $userId = $this->insertUser();
        $expired = '2026-11-27 12:00:00';
        $rows = [];

        for ($index = 0; $index < 1005; $index++) {
            $rows[] = [
                'jti_hash' => hash('sha256', 'bulk-jti-'.$index),
                'client_id' => $clientId,
                'user_id' => $userId,
                'authorization_code_id' => null,
                'refresh_family_id' => '00000000-0000-4000-8000-000000000001',
                'scopes' => '["openid"]',
                'nonce' => null,
                'authenticated_at' => null,
                'expires_at' => $expired,
                'revoked_at' => null,
                'created_at' => $expired,
                'updated_at' => $expired,
            ];
        }

        $this->capsule->getConnection()->table('oauth_provider_access_tokens')->insert($rows);
        $this->makeTokenFamily($clientId, $userId);
        $this->ageFamily('00000000-0000-4000-8000-000000000001', $expired);

        $counts = $this->pruner()->prune($this->pruneNow());

        self::assertSame(1005, $counts['access_tokens']);
        self::assertSame(1, $counts['token_families']);
        self::assertSame(0, AccessToken::query()->count());
    }

    public function test_it_keeps_a_retired_key_covering_the_access_token_lifetime(): void
    {
        $firstKid = $this->keys->activeKey()->kid;
        $this->keys->rotate();
        $now = $this->pruneNow();

        $this->ageKeyRecord($firstKid, $now->getTimestamp() - 3600);

        $counts = $this->pruner()->prune($now);

        self::assertSame(0, $counts['signing_keys']);
        self::assertCount(2, $this->store->records());
    }

    public function test_it_rejects_a_negative_grace_window(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new CredentialPruner($this->keys, -1);
    }

    public function test_it_normalizes_integer_and_numeric_string_identifiers(): void
    {
        self::assertSame(7, CredentialPruner::normalizeIdentifier(7));
        self::assertSame(7, CredentialPruner::normalizeIdentifier('7'));
    }

    public function test_it_rejects_non_numeric_identifiers(): void
    {
        $this->expectException(LogicException::class);

        CredentialPruner::normalizeIdentifier('7abc');
    }

    public function test_it_rejects_negative_identifiers(): void
    {
        $this->expectException(LogicException::class);

        CredentialPruner::normalizeIdentifier('-1');
    }

    public function test_it_rejects_identifiers_larger_than_the_integer_range(): void
    {
        $this->expectException(LogicException::class);

        CredentialPruner::normalizeIdentifier('999999999999999999999999');
    }

    private function pruner(int $graceSeconds = 86400): CredentialPruner
    {
        return new CredentialPruner($this->keys, $graceSeconds);
    }

    private function pruneNow(): DateTimeImmutable
    {
        return Carbon::now()->toDateTimeImmutable();
    }

    private function ageFamily(string $familyId, string $timestamp): void
    {
        $this->capsule->getConnection()->table('oauth_provider_token_families')
            ->where('refresh_family_id', $familyId)
            ->update(['created_at' => $timestamp, 'updated_at' => $timestamp]);
    }

    private function familyCount(string $familyId): int
    {
        return $this->capsule->getConnection()->table('oauth_provider_token_families')
            ->where('refresh_family_id', $familyId)
            ->count();
    }

    private function ageKeyRecord(string $kid, int $retiredAt): void
    {
        $path = $this->keyDirectory.'/'.$kid.'.json';
        $record = json_decode((string) file_get_contents($path), true, 512, JSON_THROW_ON_ERROR);
        $record['retired_at'] = $retiredAt;
        file_put_contents($path, json_encode($record, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES));
    }
}
