<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Console\Commands;

use DateTimeImmutable;
use Illuminate\Console\Command;
use PanelAuth\OAuthProvider\Services\CredentialPruner;
use Throwable;

final class PruneCommand extends Command
{
    protected $signature = 'oauth-provider:prune';

    protected $description = 'Delete expired OAuth credentials and retired signing keys past their retention windows';

    public function handle(): int
    {
        $pruner = $this->laravel->make(CredentialPruner::class);
        $now = new DateTimeImmutable;

        try {
            $counts = $pruner->pruneCredentials($now);
        } catch (Throwable) {
            $this->components->error('OAuth pruning failed.');

            return self::FAILURE;
        }

        foreach ($counts as $category => $count) {
            $this->components->info("{$category}: {$count} deleted.");
        }

        try {
            $prunedKeys = $pruner->pruneKeys($now);
        } catch (Throwable) {
            $this->components->error('OAuth signing-key pruning failed.');

            return self::FAILURE;
        }

        $this->components->info("signing_keys: {$prunedKeys} deleted.");

        return self::SUCCESS;
    }
}
