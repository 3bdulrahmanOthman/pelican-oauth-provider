<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Exceptions;

use RuntimeException;

final class InvalidJwtException extends RuntimeException
{
    public function __construct()
    {
        parent::__construct('The access token is invalid.');
    }
}
