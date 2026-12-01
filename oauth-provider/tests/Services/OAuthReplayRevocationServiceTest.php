<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Services;

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use PanelAuth\OAuthProvider\Models\AccessToken;
use PanelAuth\OAuthProvider\Models\RefreshToken;
use PanelAuth\OAuthProvider\Services\OAuthReplayRevocationService;
use PanelAuth\OAuthProvider\Services\TokenFamilyService;
use PanelAuth\OAuthProvider\Tests\Support\DatabaseTestCase;

final class OAuthReplayRevocationServiceTest extends DatabaseTestCase
{
    public function test_it_revokes_every_access_and_refresh_token_in_a_family(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $familyId = '00000000-0000-4000-8000-000000000001';
        $otherFamilyId = '00000000-0000-4000-8000-000000000002';
        $accessTokens = [
            $this->makeAccessToken($client->id, $userId, ['jti' => 'access-one', 'refresh_family_id' => $familyId]),
            $this->makeAccessToken($client->id, $userId, ['jti' => 'access-two', 'refresh_family_id' => $familyId]),
        ];
        $refreshTokens = [
            $this->makeRefreshToken($client->id, $userId, ['token' => 'refresh-one', 'refresh_family_id' => $familyId]),
            $this->makeRefreshToken($client->id, $userId, ['token' => 'refresh-two', 'refresh_family_id' => $familyId]),
        ];
        $unrelated = $this->makeAccessToken($client->id, $userId, [
            'jti' => 'unrelated',
            'refresh_family_id' => $otherFamilyId,
        ]);

        (new OAuthReplayRevocationService(new TokenFamilyService))->revokePending([$familyId], []);

        foreach ($accessTokens as $token) {
            self::assertNotNull($token->refresh()->revoked_at);
        }
        foreach ($refreshTokens as $token) {
            self::assertNotNull($token->refresh()->revoked_at);
        }
        self::assertNull($unrelated->refresh()->revoked_at);

        $connection = Schema::getConnection();
        self::assertNotNull($connection->table('oauth_provider_token_families')->where('refresh_family_id', $familyId)->value('revoked_at'));
        self::assertNull($connection->table('oauth_provider_token_families')->where('refresh_family_id', $otherFamilyId)->value('revoked_at'));
    }

    public function test_it_resolves_and_revokes_all_families_created_by_a_replayed_code(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $code = $this->makeAuthorizationCode($client->id, $userId);
        $firstFamilyId = '00000000-0000-4000-8000-000000000001';
        $secondFamilyId = '00000000-0000-4000-8000-000000000002';
        $firstAccess = $this->makeAccessToken($client->id, $userId, [
            'jti' => 'first-access',
            'authorization_code_id' => $code->id,
            'refresh_family_id' => $firstFamilyId,
        ]);
        $secondAccess = $this->makeAccessToken($client->id, $userId, [
            'jti' => 'second-access',
            'authorization_code_id' => $code->id,
            'refresh_family_id' => $secondFamilyId,
        ]);
        $firstRefresh = $this->makeRefreshToken($client->id, $userId, [
            'token' => 'first-refresh',
            'refresh_family_id' => $firstFamilyId,
        ]);
        $secondRefresh = $this->makeRefreshToken($client->id, $userId, [
            'token' => 'second-refresh',
            'refresh_family_id' => $secondFamilyId,
        ]);

        (new OAuthReplayRevocationService(new TokenFamilyService))->revokePending([], [$code->id]);

        self::assertNotNull($code->refresh()->revoked_at);
        self::assertNotNull($firstAccess->refresh()->revoked_at);
        self::assertNotNull($secondAccess->refresh()->revoked_at);
        self::assertNotNull($firstRefresh->refresh()->revoked_at);
        self::assertNotNull($secondRefresh->refresh()->revoked_at);
    }

    public function test_it_revokes_orphaned_tokens_when_the_family_anchor_is_missing(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $familyId = '00000000-0000-4000-8000-000000000001';
        $access = AccessToken::create($this->accessTokenAttributes($client->id, $userId, ['refresh_family_id' => $familyId]));
        $refresh = RefreshToken::create($this->refreshTokenAttributes($client->id, $userId, ['refresh_family_id' => $familyId]));

        (new OAuthReplayRevocationService(new TokenFamilyService))->revokePending([$familyId], []);

        self::assertNotNull($access->refresh()->revoked_at);
        self::assertNotNull($refresh->refresh()->revoked_at);
    }

    public function test_it_recovers_code_linked_families_when_the_family_anchor_is_missing(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $code = $this->makeAuthorizationCode($client->id, $userId);
        $familyId = '00000000-0000-4000-8000-000000000001';
        $access = AccessToken::create($this->accessTokenAttributes($client->id, $userId, [
            'authorization_code_id' => $code->id,
            'refresh_family_id' => $familyId,
        ]));
        $refresh = RefreshToken::create($this->refreshTokenAttributes($client->id, $userId, [
            'refresh_family_id' => $familyId,
        ]));

        (new OAuthReplayRevocationService(new TokenFamilyService))->revokePending([], [$code->id]);

        self::assertNotNull($code->refresh()->revoked_at);
        self::assertNotNull($access->refresh()->revoked_at);
        self::assertNotNull($refresh->refresh()->revoked_at);
    }

    public function test_it_acquires_family_locks_in_a_stable_sorted_order(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $unordered = [
            '00000000-0000-4000-8000-0000000000c3',
            '00000000-0000-4000-8000-0000000000a1',
            '00000000-0000-4000-8000-0000000000b2',
        ];

        foreach ($unordered as $familyId) {
            $this->makeTokenFamily($client->id, $userId, ['refresh_family_id' => $familyId]);
        }

        $sorted = $unordered;
        sort($sorted, SORT_STRING);

        // Overlapping revocations must acquire shared family rows in the same
        // order, otherwise two replay cleanups could deadlock. lockAll() sorts
        // and de-duplicates first; observe the per-family lookups it issues.
        self::assertSame($sorted, $this->lockOrder($unordered));
        self::assertSame($sorted, $this->lockOrder(array_reverse($unordered)));
        self::assertSame($sorted, $this->lockOrder(array_merge($unordered, $unordered)));
    }

    /**
     * @param  list<string>  $familyIds
     * @return list<string>
     */
    private function lockOrder(array $familyIds): array
    {
        $observed = [];

        $listener = function ($query) use (&$observed): void {
            $sql = strtolower((string) $query->sql);

            if (! str_starts_with($sql, 'select') || ! str_contains($sql, 'oauth_provider_token_families')) {
                return;
            }

            foreach ($query->bindings as $binding) {
                if (is_string($binding) && str_starts_with($binding, '00000000-0000-4000-8000-')) {
                    $observed[] = $binding;
                    break;
                }
            }
        };

        DB::listen($listener);

        try {
            (new TokenFamilyService)->lockAll($familyIds);
        } finally {
            // No unsubscribe API; the guard below keeps later listeners idle.
            $observed = array_values(array_unique($observed));
        }

        return $observed;
    }

    public function test_revocation_is_idempotent(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $familyId = '00000000-0000-4000-8000-000000000001';
        $token = $this->makeAccessToken($client->id, $userId, ['refresh_family_id' => $familyId]);
        $service = new OAuthReplayRevocationService(new TokenFamilyService);

        $service->revokePending([$familyId], []);
        $service->revokePending([$familyId], []);

        self::assertSame(1, AccessToken::query()->whereKey($token->id)->whereNotNull('revoked_at')->count());
        self::assertSame(0, RefreshToken::query()->where('refresh_family_id', $familyId)->count());
    }
}
