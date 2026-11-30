<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Http;

use League\OAuth2\Server\AuthorizationServer;
use PHPUnit\Framework\Attributes\Test;
use RuntimeException;

final class AuthorizationServerWiringTest extends HttpTestCase
{
    #[Test]
    public function the_authorization_server_is_scoped_to_one_http_request(): void
    {
        $server = $this->app->make(AuthorizationServer::class);

        self::assertInstanceOf(AuthorizationServer::class, $server);
        self::assertSame($server, $this->app->make(AuthorizationServer::class));

        $this->app->forgetScopedInstances();

        self::assertNotSame($server, $this->app->make(AuthorizationServer::class));
    }

    #[Test]
    public function the_league_payload_key_requires_a_base64_encoded_32_byte_application_key(): void
    {
        config(['app.key' => 'base64:'.base64_encode(str_repeat("\x01", 16))]);

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('The OAuth provider requires a base64-encoded 32-byte application key.');

        $this->app->make(AuthorizationServer::class);
    }

    #[Test]
    public function malformed_application_key_encoding_fails_closed(): void
    {
        config(['app.key' => 'not-valid-base64!']);

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('The OAuth provider requires a base64-encoded 32-byte application key.');

        $this->app->make(AuthorizationServer::class);
    }
}
