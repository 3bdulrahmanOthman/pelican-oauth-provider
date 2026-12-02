<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Models;

use Carbon\Carbon;
use PanelAuth\OAuthProvider\Exceptions\InvalidClientSecretException;
use PanelAuth\OAuthProvider\Models\OAuthClient;
use PanelAuth\OAuthProvider\Tests\Support\DatabaseTestCase;
use PHPUnit\Framework\Attributes\DataProvider;

final class OAuthClientTest extends DatabaseTestCase
{
    public function test_it_casts_client_metadata_and_hides_the_secret_hash(): void
    {
        $client = $this->makeClient();

        self::assertTrue($client->confidential);
        self::assertSame(['https://client.example/callback'], $client->redirect_uris);
        self::assertSame(['openid', 'profile'], $client->scopes);
        self::assertArrayNotHasKey('secret_hash', $client->toArray());
        self::assertStringNotContainsString($client->secret_hash, $client->toJson());
    }

    public function test_it_distinguishes_confidential_and_public_clients(): void
    {
        $confidential = $this->makeClient();
        $public = $this->makeClient([
            'client_id' => str_repeat('a', 42).'b',
            'confidential' => false,
            'secret' => null,
        ]);

        self::assertTrue($confidential->isConfidential());
        self::assertFalse($confidential->isPublic());
        self::assertFalse($public->isConfidential());
        self::assertTrue($public->isPublic());
        self::assertNull($public->secret_hash);
    }

    public function test_it_rejects_a_confidential_client_without_a_secret(): void
    {
        $this->expectException(InvalidClientSecretException::class);

        $this->makeClient(['secret' => null]);
    }

    public function test_it_rejects_a_confidential_client_when_the_secret_is_omitted(): void
    {
        $attributes = $this->clientAttributes();
        unset($attributes['secret']);

        $this->expectException(InvalidClientSecretException::class);

        OAuthClient::create($attributes);
    }

    public function test_it_validates_a_null_secret_independently_of_attribute_order(): void
    {
        $attributes = $this->clientAttributes(['secret' => null]);
        $secret = $attributes['secret'];
        unset($attributes['secret']);

        $this->expectException(InvalidClientSecretException::class);

        OAuthClient::create(['secret' => $secret, ...$attributes]);
    }

    public function test_it_treats_an_omitted_confidential_flag_as_the_database_default(): void
    {
        $attributes = $this->clientAttributes(['secret' => null]);
        unset($attributes['confidential']);

        $this->expectException(InvalidClientSecretException::class);

        OAuthClient::create($attributes);
    }

    public function test_it_defaults_new_clients_to_confidential(): void
    {
        $attributes = $this->clientAttributes();
        unset($attributes['confidential']);

        $client = OAuthClient::create($attributes);

        self::assertTrue($client->isConfidential());
        self::assertTrue($client->refresh()->isConfidential());
    }

    public function test_it_allows_a_public_client_null_secret_before_the_confidential_flag(): void
    {
        $attributes = $this->clientAttributes([
            'client_id' => str_repeat('a', 42).'b',
            'confidential' => false,
            'secret' => null,
        ]);
        $secret = $attributes['secret'];
        unset($attributes['secret']);

        $client = OAuthClient::create(['secret' => $secret, ...$attributes]);

        self::assertTrue($client->isPublic());
        self::assertNull($client->secret_hash);
    }

    public function test_it_rejects_clearing_a_confidential_client_secret(): void
    {
        $client = $this->makeClient();
        $client->secret = null;

        $this->expectException(InvalidClientSecretException::class);

        $client->save();
    }

    public function test_it_rejects_directly_clearing_a_confidential_client_secret_hash(): void
    {
        $client = $this->makeClient();
        $client->secret_hash = null;

        $this->expectException(InvalidClientSecretException::class);

        $client->save();
    }

    public function test_it_rejects_a_public_to_confidential_transition_without_a_secret(): void
    {
        $client = $this->makeClient([
            'client_id' => str_repeat('a', 42).'b',
            'confidential' => false,
            'secret' => null,
        ]);
        $client->confidential = true;

        $this->expectException(InvalidClientSecretException::class);

        $client->save();
    }

    public function test_it_hashes_a_supplied_public_client_secret(): void
    {
        $secret = str_repeat('p', 43);
        $client = $this->makeClient([
            'client_id' => str_repeat('a', 42).'b',
            'confidential' => false,
            'secret' => $secret,
        ]);

        self::assertSame(hash('sha256', $secret), $client->secret_hash);
        self::assertArrayNotHasKey('secret_hash', $client->toArray());
    }

    #[DataProvider('invalidClientSecrets')]
    public function test_it_rejects_an_invalid_supplied_public_client_secret(string $secret): void
    {
        $this->expectException(InvalidClientSecretException::class);

        $this->makeClient([
            'client_id' => str_repeat('a', 42).'b',
            'confidential' => false,
            'secret' => $secret,
        ]);
    }

    #[DataProvider('invalidClientSecrets')]
    public function test_it_rejects_invalid_client_secrets(string $secret): void
    {
        $this->expectException(InvalidClientSecretException::class);

        $this->makeClient(['secret' => $secret]);
    }

    public static function invalidClientSecrets(): array
    {
        return [
            'empty' => [''],
            'too short' => [str_repeat('s', 42)],
            'too long' => [str_repeat('s', 44)],
            'invalid characters' => ['!'.str_repeat('s', 42)],
        ];
    }

    public function test_it_revokes_a_client_without_moving_the_original_revocation_time(): void
    {
        $client = $this->makeClient();
        $staleClient = $client->newQuery()->findOrFail($client->getKey());

        self::assertFalse($client->isRevoked());

        $client->revoke();

        self::assertInstanceOf(Carbon::class, $client->revoked_at);
        self::assertSame('2026-11-29 12:00:00', $client->revoked_at->format('Y-m-d H:i:s'));
        self::assertTrue($client->refresh()->isRevoked());

        Carbon::setTestNow('2026-11-29 12:05:00');
        $staleClient->revoke();

        self::assertSame('2026-11-29 12:00:00', $staleClient->revoked_at?->format('Y-m-d H:i:s'));
        self::assertSame('2026-11-29 12:00:00', $client->refresh()->revoked_at?->format('Y-m-d H:i:s'));
    }

    public function test_it_scopes_clients_by_revocation_state(): void
    {
        $active = $this->makeClient();
        $revoked = $this->makeClient([
            'client_id' => str_repeat('a', 42).'b',
        ]);
        $revoked->revoked_at = '2026-11-29 11:59:00';
        $revoked->save();

        self::assertSame([$active->getKey()], OAuthClient::usable()->pluck('id')->all());
        self::assertSame([$revoked->getKey()], OAuthClient::revoked()->pluck('id')->all());
    }
}
