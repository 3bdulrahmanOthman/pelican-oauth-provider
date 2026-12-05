<?php

declare(strict_types=1);
use PanelAuth\OAuthProvider\Tests\Support\FakePelicanMfaMiddleware;
use PanelAuth\OAuthProvider\Tests\Support\FakePelicanRole;
use PanelAuth\OAuthProvider\Tests\Support\PelicanUser;

$autoloaders = [
    getenv('OAUTH_PROVIDER_VENDOR') ?: null,
    dirname(__DIR__).'/vendor/autoload.php',
    dirname(__DIR__, 2).'/vendor/autoload.php',
    dirname(__DIR__, 3).'/vendor/autoload.php',
];

$autoloader = null;
foreach ($autoloaders as $candidate) {
    if ($candidate !== null && is_file($candidate)) {
        $autoloader = $candidate;
        break;
    }
}

if ($autoloader === null) {
    throw new RuntimeException('Composer dependencies are required to run the OAuth Provider tests.');
}

require $autoloader;

$GLOBALS['__oauthProviderComposer'] = $autoloader;

spl_autoload_register(static function (string $class): void {
    $prefix = 'PanelAuth\\OAuthProvider\\';

    if (! str_starts_with($class, $prefix)) {
        return;
    }

    $relative = substr($class, strlen($prefix));
    $path = dirname(__DIR__).'/src/'.str_replace('\\', '/', $relative).'.php';

    if (is_file($path)) {
        require $path;
    }
});

if (! class_exists('App\\Models\\User')) {
    class_alias(PelicanUser::class, 'App\\Models\\User');
}

if (! class_exists('App\\Http\\Middleware\\RequireTwoFactorAuthentication')) {
    class_alias(FakePelicanMfaMiddleware::class, 'App\\Http\\Middleware\\RequireTwoFactorAuthentication');
}

if (! class_exists('App\\Models\\Role')) {
    class_alias(FakePelicanRole::class, 'App\\Models\\Role');
}
