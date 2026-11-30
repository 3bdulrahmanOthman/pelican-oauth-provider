<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Entities;

use DateTimeImmutable;
use League\OAuth2\Server\CryptKey;
use LogicException;
use PanelAuth\OAuthProvider\Entities\AccessTokenEntity;
use PanelAuth\OAuthProvider\Entities\AuthCodeEntity;
use PanelAuth\OAuthProvider\Entities\ClientEntity;
use PanelAuth\OAuthProvider\Entities\RefreshTokenEntity;
use PanelAuth\OAuthProvider\Entities\ScopeEntity;
use PanelAuth\OAuthProvider\Entities\UserEntity;
use PanelAuth\OAuthProvider\Tests\Support\PelicanUser;
use PHPUnit\Framework\TestCase;

final class LeagueEntitiesTest extends TestCase
{
    public function test_client_entity_exposes_metadata_and_only_supported_grants(): void
    {
        $entity = new ClientEntity(
            'client-id',
            'Example client',
            ['https://client.example/callback'],
            true,
        );

        self::assertSame('client-id', $entity->getIdentifier());
        self::assertSame('Example client', $entity->getName());
        self::assertSame(['https://client.example/callback'], $entity->getRedirectUri());
        self::assertTrue($entity->isConfidential());
        self::assertTrue($entity->supportsGrantType('authorization_code'));
        self::assertTrue($entity->supportsGrantType('refresh_token'));
        self::assertFalse($entity->supportsGrantType('client_credentials'));
    }

    public function test_user_entity_uses_the_immutable_pelican_uuid(): void
    {
        $user = new PelicanUser(['uuid' => '4f1cc3b5-8087-4aa5-8f41-b69ba059a86d']);

        self::assertSame('4f1cc3b5-8087-4aa5-8f41-b69ba059a86d', (new UserEntity($user))->getIdentifier());
    }

    public function test_user_entity_rejects_an_empty_pelican_identifier(): void
    {
        $this->expectException(LogicException::class);

        (new UserEntity(new PelicanUser(['uuid' => ''])))->getIdentifier();
    }

    public function test_scope_entity_serializes_to_the_identifier_expected_by_league(): void
    {
        $entity = new ScopeEntity('openid');

        self::assertSame('openid', $entity->getIdentifier());
        self::assertSame('openid', $entity->jsonSerialize());
        self::assertSame('["openid"]', json_encode([$entity], JSON_THROW_ON_ERROR));
    }

    public function test_auth_code_entity_round_trips_protocol_metadata(): void
    {
        $client = new ClientEntity('client-id', 'Example client', 'https://client.example/callback', false);
        $scope = new ScopeEntity('openid');
        $expiresAt = new DateTimeImmutable('2026-11-29 12:01:00');
        $entity = new AuthCodeEntity;

        $entity->setIdentifier('code-id');
        $entity->setClient($client);
        $entity->setUserIdentifier('user-uuid');
        $entity->setRedirectUri('https://client.example/callback');
        $entity->setExpiryDateTime($expiresAt);
        $entity->addScope($scope);

        self::assertSame('code-id', $entity->getIdentifier());
        self::assertSame($client, $entity->getClient());
        self::assertSame('user-uuid', $entity->getUserIdentifier());
        self::assertSame('https://client.example/callback', $entity->getRedirectUri());
        self::assertSame($expiresAt, $entity->getExpiryDateTime());
        self::assertSame([$scope], $entity->getScopes());
    }

    public function test_refresh_token_entity_retains_its_associated_access_token(): void
    {
        $accessToken = new AccessTokenEntity('https://panel.example');
        $entity = new RefreshTokenEntity;
        $expiresAt = new DateTimeImmutable('2026-12-29 12:00:00');

        $entity->setIdentifier('refresh-id');
        $entity->setExpiryDateTime($expiresAt);
        $entity->setAccessToken($accessToken);

        self::assertSame('refresh-id', $entity->getIdentifier());
        self::assertSame($expiresAt, $entity->getExpiryDateTime());
        self::assertSame($accessToken, $entity->getAccessToken());
    }

    public function test_access_token_entity_signs_rs256_jwt_with_expected_claims(): void
    {
        $key = openssl_pkey_new([
            'private_key_bits' => 2048,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);

        self::assertNotFalse($key);
        self::assertTrue(openssl_pkey_export($key, $privateKey));
        $details = openssl_pkey_get_details($key);
        self::assertIsArray($details);
        $publicKey = $details['key'];

        $client = new ClientEntity('client-id', 'Example client', 'https://client.example/callback', false);
        $entity = new AccessTokenEntity('https://panel.example', 'active-key');
        $entity->setIdentifier('jti-value');
        $entity->setClient($client);
        $entity->setUserIdentifier('user-uuid');
        $entity->addScope(new ScopeEntity('openid'));
        $entity->setExpiryDateTime(new DateTimeImmutable('2026-11-29 13:00:00'));
        $entity->setPrivateKey(new CryptKey($privateKey));

        $jwt = $entity->toString();
        [$encodedHeader, $encodedPayload, $encodedSignature] = explode('.', $jwt);
        $header = json_decode($this->decodeBase64Url($encodedHeader), true, flags: JSON_THROW_ON_ERROR);
        $payload = json_decode($this->decodeBase64Url($encodedPayload), true, flags: JSON_THROW_ON_ERROR);
        $signature = $this->decodeBase64Url($encodedSignature);

        self::assertSame('RS256', $header['alg']);
        self::assertSame('active-key', $header['kid']);
        self::assertSame('https://panel.example', $payload['iss']);
        self::assertSame('client-id', $payload['aud']);
        self::assertSame('user-uuid', $payload['sub']);
        self::assertSame('jti-value', $payload['jti']);
        self::assertSame('openid', $payload['scope']);
        self::assertSame(strtotime('2026-11-29 13:00:00'), $payload['exp']);
        self::assertSame(1, openssl_verify($encodedHeader.'.'.$encodedPayload, $signature, $publicKey, OPENSSL_ALGO_SHA256));
    }

    public function test_access_token_entity_requires_configuration_before_serialization(): void
    {
        $entity = new AccessTokenEntity('https://panel.example');
        $entity->setIdentifier('jti-value');

        $this->expectException(LogicException::class);

        $entity->toString();
    }

    public function test_authorization_code_requires_an_identifier_before_it_can_be_read(): void
    {
        $this->expectException(LogicException::class);

        (new AuthCodeEntity)->getIdentifier();
    }

    public function test_refresh_token_requires_an_identifier_before_it_can_be_read(): void
    {
        $this->expectException(LogicException::class);

        (new RefreshTokenEntity)->getIdentifier();
    }

    public function test_access_token_requires_an_identifier_before_it_can_be_read(): void
    {
        $this->expectException(LogicException::class);

        (new AccessTokenEntity('https://panel.example'))->getIdentifier();
    }

    private function decodeBase64Url(string $value): string
    {
        $decoded = base64_decode(strtr($value, '-_', '+/'), true);

        self::assertIsString($decoded);

        return $decoded;
    }
}
