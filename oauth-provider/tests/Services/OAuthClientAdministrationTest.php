<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Services;

use Illuminate\Support\Facades\Schema;
use InvalidArgumentException;
use LogicException;
use PanelAuth\OAuthProvider\Exceptions\InvalidClientSecretException;
use PanelAuth\OAuthProvider\Exceptions\InvalidRedirectUriException;
use PanelAuth\OAuthProvider\Exceptions\InvalidScopeException;
use PanelAuth\OAuthProvider\Models\AccessToken;
use PanelAuth\OAuthProvider\Models\AuthorizationCode;
use PanelAuth\OAuthProvider\Models\OAuthClient;
use PanelAuth\OAuthProvider\Models\RefreshToken;
use PanelAuth\OAuthProvider\Models\TokenFamily;
use PanelAuth\OAuthProvider\Services\OAuthClientAdministration;
use PanelAuth\OAuthProvider\Services\OAuthClientSecret;
use PanelAuth\OAuthProvider\Services\OAuthReplayRevocationService;
use PanelAuth\OAuthProvider\Services\RedirectUriValidator;
use PanelAuth\OAuthProvider\Services\ScopeRegistry;
use PanelAuth\OAuthProvider\Services\TokenFamilyService;
use PanelAuth\OAuthProvider\Tests\Support\DatabaseTestCase;

final class OAuthClientAdministrationTest extends DatabaseTestCase
{
    public function test_it_creates_a_confidential_client_with_a_one_time_secret(): void
    {
        $result = $this->administration()->create(
            'My application',
            'A test application',
            true,
            ['https://app.example/callback'],
            ['openid', 'profile'],
        );

        $client = $result['client'];
        $secret = $result['secret'];

        self::assertInstanceOf(OAuthClient::class, $client);
        self::assertIsString($secret);
        self::assertSame(43, strlen($client->client_id));
        self::assertSame(43, strlen($secret));
        self::assertSame('My application', $client->name);
        self::assertSame('A test application', $client->description);
        self::assertTrue($client->isConfidential());
        self::assertSame(['https://app.example/callback'], $client->redirect_uris);
        self::assertSame(['openid', 'profile'], $client->scopes);
        self::assertSame(hash('sha256', $secret), $client->secret_hash);
        self::assertNotSame($secret, $client->secret_hash);
        self::assertTrue((new OAuthClientSecret)->verify($secret, $client->secret_hash));
    }

    public function test_it_creates_a_public_client_without_a_secret(): void
    {
        $result = $this->administration()->create(
            'Single page app',
            null,
            false,
            ['https://spa.example/callback'],
            ['openid'],
        );

        self::assertNull($result['secret']);
        self::assertNull($result['client']->secret_hash);
        self::assertTrue($result['client']->isPublic());
    }

    public function test_it_rejects_invalid_redirect_uris_on_creation(): void
    {
        $administration = $this->administration();

        foreach ([
            [],
            ['http://app.example/callback'],
            ['ftp://app.example/callback'],
            ['https://app.example/callback#fragment'],
            ['https://user:pass@app.example/callback'],
            ['https://app.example/callback', 'https://app.example/callback'],
            ['not a uri'],
            [123],
            array_fill(0, 21, 'https://app.example/callback'),
        ] as $redirectUris) {
            try {
                $administration->create('Client', null, true, $redirectUris, ['openid']);
                self::fail('Expected invalid redirect URIs to be rejected.');
            } catch (InvalidRedirectUriException) {
                // expected
            }
        }

        self::assertSame(0, OAuthClient::query()->count());
    }

    public function test_loopback_http_redirects_require_explicit_configuration(): void
    {
        try {
            $this->administration()->create('Client', null, false, ['http://127.0.0.1:8000/callback'], ['openid']);
            self::fail('Expected loopback HTTP to be rejected by default.');
        } catch (InvalidRedirectUriException) {
            // expected
        }

        $result = $this->administration(true)->create('Client', null, false, ['http://127.0.0.1:8000/callback'], ['openid']);

        self::assertSame(['http://127.0.0.1:8000/callback'], $result['client']->redirect_uris);
    }

    public function test_it_rejects_invalid_scopes_on_creation(): void
    {
        $administration = $this->administration();

        foreach ([[], ['admin'], ['openid', 'admin'], [123], ['openid openid']] as $scopes) {
            try {
                $administration->create('Client', null, true, ['https://app.example/callback'], $scopes);
                self::fail('Expected invalid scopes to be rejected.');
            } catch (InvalidScopeException) {
                // expected
            }
        }

        self::assertSame(0, OAuthClient::query()->count());
    }

    public function test_it_rejects_invalid_names_and_descriptions(): void
    {
        $administration = $this->administration();

        foreach (['', '   ', str_repeat('n', 256), "bad\x00name", "bad\nname"] as $name) {
            try {
                $administration->create($name, null, true, ['https://app.example/callback'], ['openid']);
                self::fail('Expected invalid name to be rejected.');
            } catch (InvalidArgumentException) {
                // expected
            }
        }

        try {
            $administration->create('Client', str_repeat('d', 2001), true, ['https://app.example/callback'], ['openid']);
            self::fail('Expected overlong description to be rejected.');
        } catch (InvalidArgumentException) {
            // expected
        }

        self::assertSame(0, OAuthClient::query()->count());
    }

    public function test_it_measures_name_and_description_length_in_characters(): void
    {
        $administration = $this->administration();
        $name = str_repeat('é', 255);

        $result = $administration->create($name, str_repeat('é', 2000), true, ['https://app.example/callback'], ['openid']);
        self::assertSame($name, $result['client']->name);

        $this->expectException(InvalidArgumentException::class);
        $administration->create(str_repeat('é', 256), null, true, ['https://app.example/callback'], ['openid']);
    }

    public function test_it_updates_metadata_without_touching_identity_or_credentials(): void
    {
        $created = $this->administration()->create('Original', null, true, ['https://app.example/callback'], ['openid']);
        $client = $created['client'];
        $originalHash = $client->secret_hash;

        $this->administration()->update(
            $client,
            'Renamed',
            'Updated description',
            ['https://new.example/callback', 'https://other.example/oauth'],
            ['openid', 'email'],
        );

        $client->refresh();

        self::assertSame($created['client']->client_id, $client->client_id);
        self::assertSame('Renamed', $client->name);
        self::assertSame('Updated description', $client->description);
        self::assertSame(['https://new.example/callback', 'https://other.example/oauth'], $client->redirect_uris);
        self::assertSame(['openid', 'email'], $client->scopes);
        self::assertTrue($client->isConfidential());
        self::assertSame($originalHash, $client->secret_hash);
    }

    public function test_it_rejects_invalid_updates_without_changing_stored_values(): void
    {
        $client = $this->administration()->create('Original', null, true, ['https://app.example/callback'], ['openid'])['client'];

        try {
            $this->administration()->update($client, 'Renamed', null, ['http://app.example/callback'], ['openid']);
            self::fail('Expected invalid redirect update to be rejected.');
        } catch (InvalidRedirectUriException) {
            // expected
        }

        try {
            $this->administration()->update($client, 'Renamed', null, ['https://app.example/callback'], ['admin']);
            self::fail('Expected invalid scope update to be rejected.');
        } catch (InvalidScopeException) {
            // expected
        }

        $client->refresh();

        self::assertSame('Original', $client->name);
        self::assertSame(['https://app.example/callback'], $client->redirect_uris);
        self::assertSame(['openid'], $client->scopes);
    }

    public function test_it_rejects_updates_to_revoked_clients(): void
    {
        $client = $this->administration()->create('Original', null, true, ['https://app.example/callback'], ['openid'])['client'];
        $client->revoke();

        $this->expectException(LogicException::class);

        $this->administration()->update($client, 'Renamed', null, ['https://app.example/callback'], ['openid']);
    }

    public function test_secret_rotation_replaces_the_hash_and_returns_the_new_secret_once(): void
    {
        $administration = $this->administration();
        $created = $administration->create('Client', null, true, ['https://app.example/callback'], ['openid']);
        $client = $created['client'];
        $oldSecret = $created['secret'];
        $oldHash = $client->secret_hash;

        $newSecret = $administration->rotateSecret($client);

        self::assertNotSame($oldSecret, $newSecret);
        self::assertSame(43, strlen($newSecret));
        self::assertSame(hash('sha256', $newSecret), $client->secret_hash);
        self::assertNotSame($oldHash, $client->secret_hash);
        self::assertTrue((new OAuthClientSecret)->verify($newSecret, $client->secret_hash));
        self::assertFalse((new OAuthClientSecret)->verify($oldSecret, $client->secret_hash));
        self::assertFalse($client->isRevoked());
    }

    public function test_secret_rotation_revokes_every_client_credential_but_spares_other_clients(): void
    {
        $administration = $this->administration();
        $client = $administration->create('Client', null, true, ['https://app.example/callback'], ['openid'])['client'];
        $otherClient = $administration->create('Other', null, true, ['https://other.example/callback'], ['openid'])['client'];
        $userId = $this->insertUser();

        $code = $this->makeAuthorizationCode($client->id, $userId);
        $accessToken = $this->makeAccessToken($client->id, $userId);
        $refreshToken = $this->makeRefreshToken($client->id, $userId);
        $otherCode = $this->makeAuthorizationCode($otherClient->id, $userId, ['code' => 'other-code']);
        $otherAccessToken = $this->makeAccessToken($otherClient->id, $userId, [
            'jti' => 'other-jti',
            'refresh_family_id' => '00000000-0000-4000-8000-000000000002',
        ]);
        $otherRefreshToken = $this->makeRefreshToken($otherClient->id, $userId, [
            'token' => 'other-refresh',
            'refresh_family_id' => '00000000-0000-4000-8000-000000000002',
        ]);

        $administration->rotateSecret($client);

        self::assertNotNull($code->fresh()->revoked_at);
        self::assertNotNull($accessToken->fresh()->revoked_at);
        self::assertNotNull($refreshToken->fresh()->revoked_at);
        self::assertNotNull(TokenFamily::query()->where('client_id', $client->id)->first()->revoked_at);

        self::assertNull($otherCode->fresh()->revoked_at);
        self::assertNull($otherAccessToken->fresh()->revoked_at);
        self::assertNull($otherRefreshToken->fresh()->revoked_at);
        self::assertNull(TokenFamily::query()->where('client_id', $otherClient->id)->first()->revoked_at);
    }

    public function test_secret_rotation_rejects_public_clients(): void
    {
        $client = $this->administration()->create('Public', null, false, ['https://spa.example/callback'], ['openid'])['client'];

        $this->expectException(InvalidClientSecretException::class);

        $this->administration()->rotateSecret($client);
    }

    public function test_secret_rotation_rejects_revoked_clients(): void
    {
        $client = $this->administration()->create('Client', null, true, ['https://app.example/callback'], ['openid'])['client'];
        $client->revoke();

        $this->expectException(LogicException::class);

        $this->administration()->rotateSecret($client);
    }

    public function test_rotation_leaves_credentials_untouched_when_revocation_input_is_invalid(): void
    {
        $administration = $this->administration();
        $client = $administration->create('Client', null, true, ['https://app.example/callback'], ['openid'])['client'];
        $userId = $this->insertUser();
        $this->makeAccessToken($client->id, $userId);
        $originalHash = $client->secret_hash;

        Schema::getConnection()->table('oauth_provider_token_families')
            ->where('client_id', $client->id)
            ->update(['refresh_family_id' => '']);

        try {
            $administration->rotateSecret($client);
            self::fail('Expected invalid family identifiers to abort rotation.');
        } catch (LogicException) {
            // expected
        }

        $client->refresh();

        self::assertSame($originalHash, $client->secret_hash);
        self::assertNull(AccessToken::query()->where('client_id', $client->id)->value('revoked_at'));
        self::assertNull(RefreshToken::query()->where('client_id', $client->id)->value('revoked_at'));
        self::assertNull(AuthorizationCode::query()->where('client_id', $client->id)->value('revoked_at'));
    }

    private function administration(bool $allowLoopbackHttp = false): OAuthClientAdministration
    {
        $tokenFamilies = new TokenFamilyService;

        return new OAuthClientAdministration(
            new OAuthClientSecret,
            new RedirectUriValidator,
            new ScopeRegistry,
            new OAuthReplayRevocationService($tokenFamilies),
            $allowLoopbackHttp,
        );
    }
}
