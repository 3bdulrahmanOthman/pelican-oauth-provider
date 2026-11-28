<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Exceptions;

use RuntimeException;

final class KeyStorageException extends RuntimeException
{
    public function __construct()
    {
        parent::__construct('OAuth signing key storage is unavailable.');
    }
}
