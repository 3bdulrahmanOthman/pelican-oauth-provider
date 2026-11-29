<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Models;

use App\Models\User;
use Carbon\CarbonInterface;
use Illuminate\Database\Eloquent\Attributes\Scope;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Str;
use PanelAuth\OAuthProvider\Models\Concerns\HashesCredentials;

/**
 * @property int $id
 * @property non-empty-string $token_hash
 * @property int $client_id
 * @property int $user_id
 * @property non-empty-string $refresh_family_id
 * @property list<string> $scopes
 * @property CarbonInterface $expires_at
 * @property CarbonInterface|null $revoked_at
 * @property CarbonInterface|null $rotated_at
 *
 * @method static Builder<static> usable()
 * @method static Builder<static> expired()
 * @method static Builder<static> revoked()
 * @method static Builder<static> rotated()
 * @method static Builder<static> inRefreshFamily(string $refreshFamilyId)
 */
final class RefreshToken extends Model
{
    use HashesCredentials;

    protected $table = 'oauth_provider_refresh_tokens';

    protected $fillable = [
        'token',
        'client_id',
        'user_id',
        'refresh_family_id',
        'scopes',
        'expires_at',
    ];

    protected $hidden = ['token_hash'];

    protected static function booted(): void
    {
        self::creating(static function (self $model): void {
            if (blank($model->refresh_family_id)) {
                $model->refresh_family_id = (string) Str::uuid();
            }
        });
    }

    public function client(): BelongsTo
    {
        return $this->belongsTo(OAuthClient::class, 'client_id');
    }

    public function user(): BelongsTo
    {
        return $this->belongsTo(User::class, 'user_id');
    }

    public function isExpired(): bool
    {
        return $this->expires_at->lessThanOrEqualTo(Date::now());
    }

    public function isRevoked(): bool
    {
        return $this->revoked_at !== null;
    }

    public function isRotated(): bool
    {
        return $this->rotated_at !== null;
    }

    public function isUsable(): bool
    {
        return ! $this->isExpired() && ! $this->isRevoked() && ! $this->isRotated();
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

    public function setTokenAttribute(string $value): void
    {
        $this->hashCredential('token_hash', $value);
    }

    protected function credentialHashAttribute(): string
    {
        return 'token_hash';
    }

    protected function casts(): array
    {
        return [
            'scopes' => 'array',
            'expires_at' => 'datetime',
            'revoked_at' => 'datetime',
            'rotated_at' => 'datetime',
        ];
    }

    #[Scope]
    protected function usable(Builder $query): void
    {
        $query->whereNull('revoked_at')
            ->whereNull('rotated_at')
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
    protected function rotated(Builder $query): void
    {
        $query->whereNotNull('rotated_at');
    }

    #[Scope]
    protected function inRefreshFamily(Builder $query, string $refreshFamilyId): void
    {
        $query->where('refresh_family_id', $refreshFamilyId);
    }
}
