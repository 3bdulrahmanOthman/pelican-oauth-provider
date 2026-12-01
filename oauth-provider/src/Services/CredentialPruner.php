<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Services;

use Carbon\CarbonImmutable;
use DateTimeImmutable;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Facades\DB;
use InvalidArgumentException;
use LogicException;

/**
 * Removes expired OAuth credentials and retired signing keys.
 *
 * Credential rows are deleted only after their expiry plus a grace window, so
 * revoked-but-unexpired refresh tokens remain available for replay detection.
 * Token families are deleted only when no access or refresh token references
 * them and their last update is older than the grace window. Signing key
 * retention is enforced by JwtKeyService and never removes the active key.
 */
final class CredentialPruner
{
    private const CHUNK_SIZE = 1000;

    public function __construct(
        private readonly JwtKeyService $keys,
        private readonly int $graceSeconds = 86400,
    ) {
        if ($graceSeconds < 0) {
            throw new InvalidArgumentException('The OAuth provider pruning grace window must not be negative.');
        }
    }

    /** @return array{authorization_codes: int, access_tokens: int, refresh_tokens: int, token_families: int, signing_keys: int} */
    public function prune(DateTimeImmutable $now): array
    {
        $counts = $this->pruneCredentials($now);
        $counts['signing_keys'] = $this->pruneKeys($now);

        return $counts;
    }

    /**
     * Deletes expired credentials in one transaction.
     *
     * @return array{authorization_codes: int, access_tokens: int, refresh_tokens: int, token_families: int}
     */
    public function pruneCredentials(DateTimeImmutable $now): array
    {
        $cutoff = CarbonImmutable::instance($now)->subSeconds($this->graceSeconds);

        /** @var array{authorization_codes: int, access_tokens: int, refresh_tokens: int, token_families: int} $counts */
        $counts = DB::transaction(fn (): array => [
            'authorization_codes' => $this->deleteExpired('oauth_provider_authorization_codes', $cutoff),
            'access_tokens' => $this->deleteExpired('oauth_provider_access_tokens', $cutoff),
            'refresh_tokens' => $this->deleteExpired('oauth_provider_refresh_tokens', $cutoff),
            'token_families' => $this->deleteOrphanedFamilies($cutoff),
        ]);

        return $counts;
    }

    /**
     * Deletes retired signing keys past their retention window.
     *
     * Runs outside the credential transaction and under the key-store lock, so
     * a key-store failure never rolls back committed credential deletions.
     */
    public function pruneKeys(DateTimeImmutable $now): int
    {
        return $this->keys->prune($now);
    }

    /**
     * Normalizes a primary-key value returned by the database driver.
     *
     * PostgreSQL may return integer identifiers as numeric strings, while
     * SQLite and MySQL return native integers. Anything else fails closed so a
     * surprising driver cannot widen the delete set.
     */
    public static function normalizeIdentifier(mixed $id): int
    {
        if (is_int($id)) {
            if ($id < 0) {
                throw new LogicException('A pruning candidate has an invalid identifier.');
            }

            return $id;
        }

        if (is_string($id) && preg_match('/\A[0-9]+\z/', $id) === 1) {
            $normalized = (int) $id;

            if ((string) $normalized !== $id) {
                throw new LogicException('A pruning candidate has an invalid identifier.');
            }

            return $normalized;
        }

        throw new LogicException('A pruning candidate has an invalid identifier.');
    }

    private function deleteExpired(string $table, CarbonImmutable $cutoff): int
    {
        $deleted = 0;

        while (true) {
            $ids = $this->chunkIds(
                DB::table($table)->where('expires_at', '<', $cutoff)->orderBy('id')->limit(self::CHUNK_SIZE),
            );

            if ($ids === []) {
                return $deleted;
            }

            $deletedIds = DB::table($table)->whereIn('id', $ids)->delete();

            if ($deletedIds === 0) {
                throw new LogicException('A pruning deletion affected no rows.');
            }

            $deleted += $deletedIds;
        }
    }

    private function deleteOrphanedFamilies(CarbonImmutable $cutoff): int
    {
        $deleted = 0;

        while (true) {
            $ids = $this->chunkIds(
                DB::table('oauth_provider_token_families')
                    ->where('updated_at', '<', $cutoff)
                    ->whereNotExists(function (Builder $query): void {
                        $query->select(DB::raw(1))
                            ->from('oauth_provider_refresh_tokens')
                            ->whereColumn('oauth_provider_refresh_tokens.refresh_family_id', 'oauth_provider_token_families.refresh_family_id');
                    })
                    ->whereNotExists(function (Builder $query): void {
                        $query->select(DB::raw(1))
                            ->from('oauth_provider_access_tokens')
                            ->whereColumn('oauth_provider_access_tokens.refresh_family_id', 'oauth_provider_token_families.refresh_family_id');
                    })
                    ->orderBy('id')
                    ->limit(self::CHUNK_SIZE),
            );

            if ($ids === []) {
                return $deleted;
            }

            $deletedIds = DB::table('oauth_provider_token_families')->whereIn('id', $ids)->delete();

            if ($deletedIds === 0) {
                throw new LogicException('A pruning deletion affected no rows.');
            }

            $deleted += $deletedIds;
        }
    }

    /** @return list<int> */
    private function chunkIds(Builder $query): array
    {
        $ids = [];

        foreach ($query->pluck('id') as $id) {
            $ids[] = self::normalizeIdentifier($id);
        }

        return $ids;
    }
}
