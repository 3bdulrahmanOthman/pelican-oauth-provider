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
 * @property non-empty-string $jti_hash
 * @property int $client_id
 * @property int $user_id
 * @property int|null $authorization_code_id
 * @property non-empty-string $refresh_family_id
 * @property list<string> $scopes
 * @property non-empty-string|null $nonce
 * @property CarbonInterface|null $authenticated_at
 * @property CarbonInterface $expires_at
 * @property CarbonInterface|null $revoked_at
 *
 * @method static Builder<static> usable()
 * @method static Builder<static> expired()
 * @method static Builder<static> revoked()
 * @method static Builder<static> inRefreshFamily(string $refreshFamilyId)
 */
final class AccessToken extends Model
{
    use HashesCredentials;

    protected $table = 'oauth_provider_access_tokens';

    protected $fillable = [
        'jti',
        'client_id',
        'user_id',
        'authorization_code_id',
        'refresh_family_id',
        'scopes',
        'nonce',
        'authenticated_at',
        'expires_at',
    ];

    protected $hidden = ['jti_hash'];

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

    public function authorizationCode(): BelongsTo
    {
        return $this->belongsTo(AuthorizationCode::class, 'authorization_code_id');
    }

    public function isExpired(): bool
    {
        return $this->expires_at->lessThanOrEqualTo(Date::now());
    }

    public function isRevoked(): bool
    {
        return $this->revoked_at !== null;
    }

    public function isUsable(): bool
    {
        return ! $this->isExpired() && ! $this->isRevoked();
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

    public function setJtiAttribute(string $value): void
    {
        $this->hashCredential('jti_hash', $value);
    }

    protected function credentialHashAttribute(): string
    {
        return 'jti_hash';
    }

    protected function casts(): array
    {
        return [
            'scopes' => 'array',
            'authenticated_at' => 'datetime',
            'expires_at' => 'datetime',
            'revoked_at' => 'datetime',
        ];
    }

    #[Scope]
    protected function usable(Builder $query): void
    {
        $query->whereNull('revoked_at')->where('expires_at', '>', Date::now());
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
    protected function inRefreshFamily(Builder $query, string $refreshFamilyId): void
    {
        $query->where('refresh_family_id', $refreshFamilyId);
    }
}
