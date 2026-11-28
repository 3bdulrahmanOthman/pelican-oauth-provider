<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Exceptions;

use InvalidArgumentException;

final class InvalidRedirectUriException extends InvalidArgumentException
{
    public function __construct()
    {
        parent::__construct('Invalid redirect URI.');
    }
}
