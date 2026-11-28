<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider;

use Filament\Contracts\Plugin;
use Filament\Panel;

final class OAuthProviderPlugin implements Plugin
{
    public function getId(): string
    {
        return 'oauth-provider';
    }

    public function register(Panel $panel): void
    {
        $panel->discoverPages(
            plugin_path($this->getId(), 'src/Filament/Admin/Pages'),
            'PanelAuth\\OAuthProvider\\Filament\\Admin\\Pages',
        );

        $panel->discoverResources(
            plugin_path($this->getId(), 'src/Filament/Admin/Resources'),
            'PanelAuth\\OAuthProvider\\Filament\\Admin\\Resources',
        );

        $panel->discoverWidgets(
            plugin_path($this->getId(), 'src/Filament/Admin/Widgets'),
            'PanelAuth\\OAuthProvider\\Filament\\Admin\\Widgets',
        );
    }

    public function boot(Panel $panel): void {}
}
