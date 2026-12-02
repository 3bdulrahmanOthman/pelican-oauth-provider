<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Support;

use Illuminate\Foundation\Auth\User as Authenticatable;

final class PelicanUser extends Authenticatable
{
    protected $table = 'users';

    public $timestamps = false;

    protected $fillable = [
        'uuid',
        'username',
        'email',
        'password',
        'language',
        'timezone',
        'mfa_app_secret',
        'mfa_email_enabled',
    ];

    protected $attributes = [
        'language' => 'en',
        'timezone' => 'UTC',
        'mfa_email_enabled' => false,
    ];

    protected function casts(): array
    {
        return [
            'mfa_email_enabled' => 'boolean',
        ];
    }
}
