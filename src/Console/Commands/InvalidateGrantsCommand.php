<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Console\Commands;

use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;
use Throwable;

final class InvalidateGrantsCommand extends Command
{
    protected $signature = 'oauth-provider:invalidate-grants';

    protected $description = 'Revoke all outstanding OAuth grants while the provider is disabled';

    public function handle(): int
    {
        if (config('oauth-provider.enabled') !== false) {
            $this->components->error('Disable the OAuth provider before invalidating grants.');

            return self::FAILURE;
        }

        try {
            /** @var array<string, int> $counts */
            $counts = DB::transaction(function (): array {
                $counts = [];
                $now = now();

                foreach ([
                    'oauth_provider_authorization_codes',
                    'oauth_provider_access_tokens',
                    'oauth_provider_refresh_tokens',
                    'oauth_provider_token_families',
                ] as $table) {
                    $counts[$table] = DB::table($table)
                        ->whereNull('revoked_at')
                        ->update(['revoked_at' => $now, 'updated_at' => $now]);
                }

                return $counts;
            });
        } catch (Throwable) {
            $this->components->error('OAuth grants could not be invalidated.');

            return self::FAILURE;
        }

        foreach ($counts as $table => $count) {
            $this->components->info("{$table}: {$count} revoked.");
        }

        return self::SUCCESS;
    }
}
