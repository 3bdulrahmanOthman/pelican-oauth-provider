<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Exceptions;

use InvalidArgumentException;

final class InvalidScopeException extends InvalidArgumentException
{
    public function __construct()
    {
        parent::__construct('Invalid OAuth scope.');
    }
}
