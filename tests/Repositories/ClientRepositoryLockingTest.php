<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Repositories;

use Illuminate\Support\Facades\DB;
use PanelAuth\OAuthProvider\Repositories\ClientRepository;
use PanelAuth\OAuthProvider\Services\OAuthClientSecret;
use PanelAuth\OAuthProvider\Services\RedirectUriValidator;
use PanelAuth\OAuthProvider\Tests\Support\DatabaseTestCase;
use PHPUnit\Framework\Attributes\DataProvider;

/**
 * Token issuance reads the client row with a locking read so a concurrent
 * secret rotation cannot commit between validation and use.
 *
 * SQLite compiles `lockForUpdate()` to an empty clause and has no row locks,
 * so these tests cannot observe the lock itself. They assert the property that
 * makes the lock meaningful: the client read happens inside the caller's
 * transaction (where a lock is held until commit) rather than opening its own.
 * The real `for update` SQL and lock contention are verified against PostgreSQL
 * by the live integration harness, not here.
 */
final class ClientRepositoryLockingTest extends DatabaseTestCase
{
    private ClientRepository $repository;

    /** @var list<int> */
    private array $seenTransactionLevels = [];

    /** @var list<string> */
    private array $seenSql = [];

    protected function setUp(): void
    {
        parent::setUp();

        $this->repository = new ClientRepository(new OAuthClientSecret, new RedirectUriValidator);

        DB::listen(function ($query): void {
            $sql = strtolower((string) $query->sql);

            if (! str_contains($sql, 'oauth_provider_clients') || ! str_starts_with($sql, 'select')) {
                return;
            }

            $this->seenSql[] = $sql;
            $this->seenTransactionLevels[] = DB::connection()->transactionLevel();
        });
    }

    /** @return array<string, array{0: string}> */
    public static function tokenGrantTypes(): array
    {
        return [
            'authorization_code' => ['authorization_code'],
            'refresh_token' => ['refresh_token'],
        ];
    }

    #[DataProvider('tokenGrantTypes')]
    public function test_token_issuance_reads_the_client_inside_the_exchange_transaction(string $grantType): void
    {
        $client = $this->makeClient();

        $result = DB::transaction(
            fn (): bool => $this->repository->validateClient($client->client_id, str_repeat('s', 43), $grantType),
        );

        self::assertTrue($result);
        self::assertContains(1, $this->seenTransactionLevels, 'The client read must run inside the caller transaction so its lock is held until commit.');
    }

    #[DataProvider('tokenGrantTypes')]
    public function test_token_issuance_reads_a_public_client_inside_the_exchange_transaction(string $grantType): void
    {
        $client = $this->makeClient(['confidential' => false, 'secret_hash' => null]);

        $result = DB::transaction(
            fn (): bool => $this->repository->validateClient($client->client_id, null, $grantType),
        );

        self::assertTrue($result);
        self::assertContains(1, $this->seenTransactionLevels);
    }

    public function test_the_authorization_read_path_opens_no_transaction_of_its_own(): void
    {
        $client = $this->makeClient();

        $entity = $this->repository->getClientEntity($client->client_id);

        self::assertNotNull($entity);
        self::assertNotEmpty($this->seenTransactionLevels);
        self::assertNotContains(1, $this->seenTransactionLevels, 'The authorization read path must not open a transaction.');
    }

    public function test_unsupported_grants_are_rejected_before_any_client_lookup(): void
    {
        $client = $this->makeClient();

        $result = DB::transaction(
            fn (): bool => $this->repository->validateClient($client->client_id, str_repeat('s', 43), 'client_credentials'),
        );

        self::assertFalse($result);
        self::assertSame([], $this->seenSql, 'Unsupported grants must be rejected before touching the client table.');
    }

    public function test_a_wrong_secret_still_reads_the_locked_row_before_comparing(): void
    {
        $client = $this->makeClient();

        $result = DB::transaction(
            fn (): bool => $this->repository->validateClient($client->client_id, str_repeat('x', 43), 'authorization_code'),
        );

        self::assertFalse($result);
        self::assertContains(1, $this->seenTransactionLevels, 'A wrong secret must not skip the locked read and race a rotation.');
    }
}
