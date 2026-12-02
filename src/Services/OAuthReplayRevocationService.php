<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Services;

use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\DB;
use LogicException;
use PanelAuth\OAuthProvider\Models\AccessToken;
use PanelAuth\OAuthProvider\Models\AuthorizationCode;
use PanelAuth\OAuthProvider\Models\RefreshToken;
use PanelAuth\OAuthProvider\Models\TokenFamily;

final class OAuthReplayRevocationService
{
    public function __construct(private readonly TokenFamilyService $tokenFamilies) {}

    /**
     * @param  list<string>  $refreshFamilies
     * @param  list<int>  $authorizationCodes
     */
    public function revokePending(array $refreshFamilies, array $authorizationCodes): void
    {
        if ($refreshFamilies === [] && $authorizationCodes === []) {
            return;
        }

        DB::transaction(function () use ($refreshFamilies, $authorizationCodes): void {
            $revokedAt = Date::now();

            if ($authorizationCodes !== []) {
                $codeFamilyIds = TokenFamily::query()
                    ->whereIn('authorization_code_id', $authorizationCodes)
                    ->distinct()
                    ->pluck('refresh_family_id')
                    ->merge(
                        AccessToken::query()
                            ->whereIn('authorization_code_id', $authorizationCodes)
                            ->distinct()
                            ->pluck('refresh_family_id')
                    )
                    ->all();
                $familiesFromCodes = array_map(
                    static function (mixed $refreshFamilyId): string {
                        if (! is_string($refreshFamilyId) || $refreshFamilyId === '') {
                            throw new LogicException('A token family has an invalid refresh family identifier.');
                        }

                        return $refreshFamilyId;
                    },
                    $codeFamilyIds,
                );

                $refreshFamilies = array_merge($refreshFamilies, $familiesFromCodes);

                AuthorizationCode::query()
                    ->whereIn('id', $authorizationCodes)
                    ->whereNull('revoked_at')
                    ->update(['revoked_at' => $revokedAt]);
            }

            $refreshFamilies = array_values(array_unique($refreshFamilies));

            if ($refreshFamilies === []) {
                return;
            }

            $this->tokenFamilies->lockAll($refreshFamilies);

            TokenFamily::query()
                ->whereIn('refresh_family_id', $refreshFamilies)
                ->whereNull('revoked_at')
                ->update(['revoked_at' => $revokedAt]);

            AccessToken::query()
                ->whereIn('refresh_family_id', $refreshFamilies)
                ->whereNull('revoked_at')
                ->update(['revoked_at' => $revokedAt]);

            RefreshToken::query()
                ->whereIn('refresh_family_id', $refreshFamilies)
                ->whereNull('revoked_at')
                ->update(['revoked_at' => $revokedAt]);
        });
    }
}
