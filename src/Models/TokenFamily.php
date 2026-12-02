<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Models;

use Carbon\CarbonInterface;
use Illuminate\Database\Eloquent\Model;

/**
 * @property int $id
 * @property non-empty-string $refresh_family_id
 * @property int $client_id
 * @property int $user_id
 * @property int|null $authorization_code_id
 * @property CarbonInterface|null $revoked_at
 */
final class TokenFamily extends Model
{
    protected $table = 'oauth_provider_token_families';

    protected $fillable = [
        'refresh_family_id',
        'client_id',
        'user_id',
        'authorization_code_id',
    ];

    public function isRevoked(): bool
    {
        return $this->revoked_at !== null;
    }

    protected function casts(): array
    {
        return [
            'revoked_at' => 'datetime',
        ];
    }
}
