<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests;

use PHPUnit\Framework\TestCase;

final class PluginManifestTest extends TestCase
{
    public function test_manifest_matches_the_pelican_plugin_contract(): void
    {
        $pluginDirectory = dirname(__DIR__);
        $manifestPath = $pluginDirectory.'/plugin.json';

        self::assertFileExists($manifestPath);

        $manifest = json_decode(
            (string) file_get_contents($manifestPath),
            true,
            512,
            JSON_THROW_ON_ERROR,
        );

        self::assertSame('oauth-provider', $manifest['id']);
        // The plugin lives at the repository root for Hub publishing: the Hub
        // builds the download zip from the repo archive and names its root
        // folder after the plugin id, so the checkout directory name is the
        // repository name and not a contract. The zip-root folder == id rule
        // is enforced by the Hub, not by this checkout.
        self::assertNotSame('', basename($pluginDirectory));
        self::assertSame('PanelAuth\\OAuthProvider', $manifest['namespace']);
        self::assertSame('OAuthProviderPlugin', $manifest['class']);
        self::assertSame(['admin'], $manifest['panels']);
        self::assertSame(1, $manifest['api_version']);
        self::assertSame('^1.0.0-rc.4', $manifest['panel_version']);
        self::assertSame([
            'defuse/php-encryption' => '^2.4',
            'league/oauth2-server' => '^9.5',
            'lcobucci/jwt' => '^5.6',
            'nyholm/psr7' => '^1.8',
        ], $manifest['composer_packages']);
        self::assertArrayNotHasKey('meta', $manifest);
        // The update feed moved to the main pelican.dev host; the Hub host is
        // no longer the canonical location for plugin metadata.
        self::assertSame('https://pelican.dev/plugins/oauth-provider/update.json', $manifest['update_url']);
        self::assertStringNotContainsString('hub.pelican.dev', $manifest['update_url']);
        $composer = json_decode(
            (string) file_get_contents($pluginDirectory.'/composer.json'),
            true,
            512,
            JSON_THROW_ON_ERROR,
        );
        self::assertSame('^2.4', $composer['require']['defuse/php-encryption']);
        self::assertFileExists($pluginDirectory.'/src/OAuthProviderPlugin.php');
        self::assertFileExists($pluginDirectory.'/src/Providers/OAuthProviderServiceProvider.php');
        self::assertFileExists($pluginDirectory.'/config/oauth-provider.php');
    }
}
