<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Support;

final class FakePelicanRole
{
    /** @var array<string, array<array-key, mixed>> */
    public static array $customPermissions = [];

    /** @var array<string, mixed> */
    public static array $customModelIcons = [];

    /** @param array<string, array<array-key, mixed>> $customPermissions */
    public static function registerCustomPermissions(array $customPermissions): void
    {
        self::$customPermissions = [...self::$customPermissions, ...$customPermissions];
    }

    public static function registerCustomDefaultPermissions(string $model): void
    {
        self::registerCustomPermissions([
            $model => ['viewList', 'view', 'create', 'update', 'delete'],
        ]);
    }

    public static function registerCustomModelIcon(string $model, string $icon): void
    {
        self::$customModelIcons[$model] = $icon;
    }

    public static function reset(): void
    {
        self::$customPermissions = [];
        self::$customModelIcons = [];
    }
}
