<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Models;

use Carbon\CarbonInterface;
use Illuminate\Database\Eloquent\Attributes\Scope;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Support\Facades\Date;
use PanelAuth\OAuthProvider\Exceptions\InvalidClientSecretException;
use PanelAuth\OAuthProvider\Models\Concerns\HashesCredentials;
use PanelAuth\OAuthProvider\Services\OAuthClientSecret;

/**
 * @property int $id
 * @property non-empty-string $client_id
 * @property non-empty-string $name
 * @property string|null $description
 * @property bool $confidential
 * @property non-empty-string|null $secret_hash
 * @property mixed $redirect_uris
 * @property mixed $scopes
 * @property CarbonInterface|null $revoked_at
 *
 * @method static Builder<static> usable()
 * @method static Builder<static> revoked()
 */
final class OAuthClient extends Model
{
    use HashesCredentials {
        validateCredentialHash as validateStoredCredentialHash;
    }

    protected $table = 'oauth_provider_clients';

    protected $attributes = [
        'confidential' => true,
    ];

    protected $fillable = [
        'client_id',
        'name',
        'description',
        'confidential',
        'secret',
        'redirect_uris',
        'scopes',
    ];

    protected $hidden = ['secret_hash'];

    public function authorizationCodes(): HasMany
    {
        return $this->hasMany(AuthorizationCode::class, 'client_id');
    }

    public function accessTokens(): HasMany
    {
        return $this->hasMany(AccessToken::class, 'client_id');
    }

    public function refreshTokens(): HasMany
    {
        return $this->hasMany(RefreshToken::class, 'client_id');
    }

    public function isConfidential(): bool
    {
        return $this->confidential;
    }

    public function isPublic(): bool
    {
        return ! $this->isConfidential();
    }

    public function isRevoked(): bool
    {
        return $this->revoked_at !== null;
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

    public function setSecretAttribute(?string $value): void
    {
        if ($value === null) {
            $this->attributes['secret_hash'] = null;

            return;
        }

        $this->attributes['secret_hash'] = (new OAuthClientSecret)->hash($value);
    }

    protected function validateCredentialHash(): void
    {
        $this->validateStoredCredentialHash();

        if ($this->isConfidential() && $this->secret_hash === null) {
            throw new InvalidClientSecretException;
        }
    }

    protected function credentialHashAttribute(): string
    {
        return 'secret_hash';
    }

    protected function credentialHashIsNullable(): bool
    {
        return true;
    }

    protected function casts(): array
    {
        return [
            'confidential' => 'boolean',
            'redirect_uris' => 'array',
            'scopes' => 'array',
            'revoked_at' => 'datetime',
        ];
    }

    #[Scope]
    protected function usable(Builder $query): void
    {
        $query->whereNull('revoked_at');
    }

    #[Scope]
    protected function revoked(Builder $query): void
    {
        $query->whereNotNull('revoked_at');
    }
}
