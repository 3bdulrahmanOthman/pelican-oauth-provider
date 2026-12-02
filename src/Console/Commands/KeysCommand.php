<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Console\Commands;

use Illuminate\Console\Command;
use PanelAuth\OAuthProvider\Services\EncryptedKeyStore;
use PanelAuth\OAuthProvider\Services\JwtKeyService;
use Throwable;

final class KeysCommand extends Command
{
    protected $signature = 'oauth-provider:keys
        {--generate : Ensure an active signing key exists without replacing it}
        {--rotate : Generate and activate a new signing key, retiring the current one}';

    protected $description = 'Inspect, generate, or rotate OAuth signing keys without exposing key material';

    public function handle(): int
    {
        if ($this->option('generate') && $this->option('rotate')) {
            $this->components->error('Use either --generate or --rotate, not both.');

            return self::FAILURE;
        }

        try {
            if ($this->option('generate')) {
                $kid = $this->laravel->make(JwtKeyService::class)->activeKey()->kid;
                $this->components->info("Active signing key: {$kid}");

                return self::SUCCESS;
            }

            if ($this->option('rotate')) {
                $kid = $this->laravel->make(JwtKeyService::class)->rotate();
                $this->components->info("Activated new signing key: {$kid}");
                $this->components->info('The previous key stays available for validation until its retention window expires.');

                return self::SUCCESS;
            }

            return $this->status();
        } catch (Throwable) {
            $this->components->error('The OAuth signing key operation failed.');

            return self::FAILURE;
        }
    }

    private function status(): int
    {
        $store = $this->laravel->make(EncryptedKeyStore::class);
        $records = $store->records();
        $activeKid = $store->activeKeyId();

        if ($records === []) {
            $this->components->info('No signing keys exist yet. Run oauth-provider:keys --generate to create one.');

            return self::SUCCESS;
        }

        $rows = [];

        foreach ($records as $record) {
            $rows[] = [
                $record['kid'],
                gmdate('Y-m-d H:i:s', $record['created_at']),
                $record['retired_at'] === null ? '-' : gmdate('Y-m-d H:i:s', $record['retired_at']),
                $record['kid'] === $activeKid ? 'yes' : 'no',
            ];
        }

        $this->table(['Kid', 'Created (UTC)', 'Retired (UTC)', 'Active'], $rows);

        return self::SUCCESS;
    }
}
