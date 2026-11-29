<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Support;

use Illuminate\Database\Eloquent\Model;

final class PelicanUser extends Model
{
    protected $table = 'users';

    public $timestamps = false;

    protected $fillable = ['uuid'];
}
