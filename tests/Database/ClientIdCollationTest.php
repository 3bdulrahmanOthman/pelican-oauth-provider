<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Database;

use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ClientIdCollationTest extends TestCase
{
    #[DataProvider('databaseDrivers')]
    public function test_it_uses_a_case_sensitive_client_id_collation_only_on_mysql_and_mariadb(string $driver, bool $expectsBinaryCollation): void
    {
        $capsule = new Capsule;
        $config = [
            'driver' => $driver,
            'database' => $driver === 'sqlite' ? ':memory:' : 'panel',
            'prefix' => '',
            'charset' => 'utf8mb4',
            'collation' => 'utf8mb4_unicode_ci',
        ];
        $capsule->addConnection($config);
        $capsule->setAsGlobal();

        $container = $capsule->getContainer();
        $container->instance('db', $capsule->getDatabaseManager());
        $container->instance('db.schema', $capsule->getConnection()->getSchemaBuilder());
        Facade::setFacadeApplication($container);

        try {
            $migration = require dirname(__DIR__, 2).'/database/migrations/001_create_oauth_provider_clients_table.php';
            $queries = $capsule->getConnection()->pretend(static function () use ($migration): void {
                $migration->up();
            });
            $sql = implode("\n", array_column($queries, 'query'));

            if ($expectsBinaryCollation) {
                self::assertStringContainsString("`client_id` varchar(43) collate 'utf8mb4_bin'", $sql);
            } else {
                self::assertStringNotContainsString('utf8mb4_bin', $sql);
            }
        } finally {
            $capsule->getConnection()->disconnect();
            Facade::clearResolvedInstances();
            Facade::setFacadeApplication(null);
        }
    }

    public static function databaseDrivers(): array
    {
        return [
            'mysql' => ['mysql', true],
            'mariadb' => ['mariadb', true],
            'sqlite' => ['sqlite', false],
            'postgresql' => ['pgsql', false],
        ];
    }
}
