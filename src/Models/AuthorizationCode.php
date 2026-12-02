<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Models;

use App\Models\User;
use Carbon\CarbonInterface;
use Illuminate\Database\Eloquent\Attributes\Scope;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Support\Facades\Date;
use PanelAuth\OAuthProvider\Models\Concerns\HashesCredentials;

/**
 * @property int $id
 * @property non-empty-string $code_hash
 * @property int $client_id
 * @property int $user_id
 * @property non-empty-string $redirect_uri
 * @property list<string> $scopes
 * @property non-empty-string|null $nonce
 * @property CarbonInterface|null $authenticated_at
 * @property CarbonInterface $expires_at
 * @property CarbonInterface|null $revoked_at
 * @property CarbonInterface|null $consumed_at
 *
 * @method static Builder<static> usable()
 * @method static Builder<static> expired()
 * @method static Builder<static> revoked()
 * @method static Builder<static> consumed()
 */
final class AuthorizationCode extends Model
{
    use HashesCredentials;

    protected $table = 'oauth_provider_authorization_codes';

    protected $fillable = [
        'code',
        'client_id',
        'user_id',
        'redirect_uri',
        'scopes',
        'nonce',
        'authenticated_at',
        'expires_at',
    ];

    protected $hidden = ['code_hash'];

    public function client(): BelongsTo
    {
        return $this->belongsTo(OAuthClient::class, 'client_id');
    }

    public function user(): BelongsTo
    {
        return $this->belongsTo(User::class, 'user_id');
    }

    public function accessTokens(): HasMany
    {
        return $this->hasMany(AccessToken::class, 'authorization_code_id');
    }

    public function isExpired(): bool
    {
        return $this->expires_at->lessThanOrEqualTo(Date::now());
    }

    public function isRevoked(): bool
    {
        return $this->revoked_at !== null;
    }

    public function isConsumed(): bool
    {
        return $this->consumed_at !== null;
    }

    public function isUsable(): bool
    {
        return ! $this->isExpired() && ! $this->isRevoked() && ! $this->isConsumed();
    }

    public function revoke(): void
    {
        $revokedAt = Date::now();
        $updated = $this->newQuery()
            ->whereKey($this->getKey())
            ->whereNull('revoked_at')
            ->update(['revoked_at' => $revokedAt]);

        if ($updated === 0) {
            $this->refresh();

            return;
        }

        $this->setAttribute('revoked_at', $revokedAt);
        $this->syncOriginalAttribute('revoked_at');
    }

    public function setCodeAttribute(string $value): void
    {
        $this->hashCredential('code_hash', $value);
    }

    protected function credentialHashAttribute(): string
    {
        return 'code_hash';
    }

    protected function casts(): array
    {
        return [
            'scopes' => 'array',
            'authenticated_at' => 'datetime',
            'expires_at' => 'datetime',
            'revoked_at' => 'datetime',
            'consumed_at' => 'datetime',
        ];
    }

    #[Scope]
    protected function usable(Builder $query): void
    {
        $query->whereNull('revoked_at')
            ->whereNull('consumed_at')
            ->where('expires_at', '>', Date::now());
    }

    #[Scope]
    protected function expired(Builder $query): void
    {
        $query->where('expires_at', '<=', Date::now());
    }

    #[Scope]
    protected function revoked(Builder $query): void
    {
        $query->whereNotNull('revoked_at');
    }

    #[Scope]
    protected function consumed(Builder $query): void
    {
        $query->whereNotNull('consumed_at');
    }
}
