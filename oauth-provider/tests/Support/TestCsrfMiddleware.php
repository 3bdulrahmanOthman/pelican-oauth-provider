<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Support;

use Illuminate\Foundation\Http\Middleware\ValidateCsrfToken;

final class TestCsrfMiddleware extends ValidateCsrfToken
{
    protected function runningUnitTests(): bool
    {
        return false;
    }
}
