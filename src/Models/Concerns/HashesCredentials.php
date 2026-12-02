<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Models\Concerns;

use Illuminate\Database\Eloquent\Model;
use InvalidArgumentException;

trait HashesCredentials
{
    abstract protected function credentialHashAttribute(): string;

    protected static function bootHashesCredentials(): void
    {
        static::saving(static function (Model $model): void {
            $model->validateCredentialHash();
        });
    }

    protected function credentialHashIsNullable(): bool
    {
        return false;
    }

    protected function hashCredential(string $attribute, string $value): void
    {
        $this->attributes[$attribute] = hash('sha256', $value);
    }

    protected function validateCredentialHash(): void
    {
        $hash = $this->getAttribute($this->credentialHashAttribute());

        if ($hash === null && $this->credentialHashIsNullable()) {
            return;
        }

        if (! is_string($hash) || preg_match('/\A[0-9a-f]{64}\z/', $hash) !== 1) {
            throw new InvalidArgumentException('OAuth credential hashes must be lowercase SHA-256 digests.');
        }
    }
}
