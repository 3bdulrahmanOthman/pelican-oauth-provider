<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Grant;

use App\Models\User;
use League\OAuth2\Server\Exception\OAuthServerException;
use PanelAuth\OAuthProvider\Tests\Support\LeagueServerTestCase;
use PHPUnit\Framework\Attributes\DataProvider;

final class SecureAuthCodeGrantTest extends LeagueServerTestCase
{
    public function test_it_requires_a_non_empty_state_parameter(): void
    {
        $client = $this->makeClient();

        $this->expectException(OAuthServerException::class);

        $this->server->validateAuthorizationRequest($this->authorizationRequest([
            'client_id' => $client->client_id,
            'response_type' => 'code',
            'redirect_uri' => 'https://client.example/callback',
            'scope' => 'openid',
            'code_challenge' => $this->codeChallenge(str_repeat('a', 43)),
            'code_challenge_method' => 'S256',
        ]));
    }

    #[DataProvider('invalidPkceQueries')]
    public function test_it_requires_s256_pkce_for_confidential_clients(array $pkceQuery): void
    {
        $client = $this->makeClient();

        $this->expectException(OAuthServerException::class);

        $this->server->validateAuthorizationRequest($this->authorizationRequest(array_merge([
            'client_id' => $client->client_id,
            'response_type' => 'code',
            'redirect_uri' => 'https://client.example/callback',
            'scope' => 'openid',
            'state' => 'state-value',
        ], $pkceQuery)));
    }

    public static function invalidPkceQueries(): array
    {
        $challenge = rtrim(strtr(base64_encode(hash('sha256', str_repeat('a', 43), true)), '+/', '-_'), '=');

        return [
            'missing challenge' => [[]],
            'missing method' => [['code_challenge' => $challenge]],
            'plain method' => [['code_challenge' => $challenge, 'code_challenge_method' => 'plain']],
            'wrong case' => [['code_challenge' => $challenge, 'code_challenge_method' => 's256']],
            'short challenge' => [['code_challenge' => substr($challenge, 0, -1), 'code_challenge_method' => 'S256']],
            'long challenge' => [['code_challenge' => $challenge.'a', 'code_challenge_method' => 'S256']],
            'invalid challenge character' => [['code_challenge' => str_repeat('a', 42).'+', 'code_challenge_method' => 'S256']],
        ];
    }

    public function test_it_rejects_a_noncanonical_s256_challenge_before_consent(): void
    {
        $client = $this->makeClient();

        try {
            $this->server->validateAuthorizationRequest($this->authorizationRequest([
                'client_id' => $client->client_id,
                'response_type' => 'code',
                'redirect_uri' => 'https://client.example/callback',
                'scope' => 'openid',
                'state' => 'state-value',
                'code_challenge' => str_repeat('A', 42).'B',
                'code_challenge_method' => 'S256',
            ]));
            self::fail('A noncanonical S256 challenge must be rejected before consent.');
        } catch (OAuthServerException $exception) {
            self::assertSame('invalid_request', $exception->getErrorType());
            self::assertSame('Check the `code_challenge` parameter', $exception->getPayload()['hint']);
        }
    }

    public function test_it_accepts_state_and_s256_pkce(): void
    {
        $client = $this->makeClient();

        $authorization = $this->server->validateAuthorizationRequest($this->authorizationRequest([
            'client_id' => $client->client_id,
            'response_type' => 'code',
            'redirect_uri' => 'https://client.example/callback',
            'scope' => 'openid profile',
            'state' => 'state-value',
            'code_challenge' => $this->codeChallenge(str_repeat('a', 43)),
            'code_challenge_method' => 'S256',
        ]));

        self::assertSame('state-value', $authorization->getState());
        self::assertSame('S256', $authorization->getCodeChallengeMethod());
    }

    public function test_it_rejects_scope_escalation_before_consent(): void
    {
        $client = $this->makeClient();

        $this->expectException(OAuthServerException::class);

        $this->server->validateAuthorizationRequest($this->authorizationRequest([
            'client_id' => $client->client_id,
            'response_type' => 'code',
            'redirect_uri' => 'https://client.example/callback',
            'scope' => 'openid email',
            'state' => 'state-value',
            'code_challenge' => $this->codeChallenge(str_repeat('a', 43)),
            'code_challenge_method' => 'S256',
        ]));
    }

    public function test_it_rejects_an_unregistered_redirect_uri(): void
    {
        $client = $this->makeClient();

        $this->expectException(OAuthServerException::class);

        $this->server->validateAuthorizationRequest($this->authorizationRequest([
            'client_id' => $client->client_id,
            'response_type' => 'code',
            'redirect_uri' => 'https://attacker.example/callback',
            'scope' => 'openid',
            'state' => 'state-value',
            'code_challenge' => $this->codeChallenge(str_repeat('a', 43)),
            'code_challenge_method' => 'S256',
        ]));
    }

    public function test_it_rejects_unsafe_stored_redirect_metadata_before_consent(): void
    {
        $client = $this->makeClient([
            'redirect_uris' => ['https://client.example/callback', 'http://attacker.example/callback'],
        ]);

        try {
            $this->server->validateAuthorizationRequest($this->authorizationRequest([
                'client_id' => $client->client_id,
                'response_type' => 'code',
                'redirect_uri' => 'http://attacker.example/callback',
                'scope' => 'openid',
                'state' => 'state-value',
                'code_challenge' => $this->codeChallenge(str_repeat('a', 43)),
                'code_challenge_method' => 'S256',
            ]));
            self::fail('The unsafe stored redirect metadata must make the client unusable.');
        } catch (OAuthServerException $exception) {
            self::assertSame('invalid_client', $exception->getErrorType());
        }
    }

    public function test_it_requires_an_exact_loopback_redirect_including_port(): void
    {
        $client = $this->makeClient([
            'redirect_uris' => ['http://127.0.0.1:8000/callback'],
        ]);

        try {
            $this->server->validateAuthorizationRequest($this->authorizationRequest([
                'client_id' => $client->client_id,
                'response_type' => 'code',
                'redirect_uri' => 'http://127.0.0.1:9000/callback',
                'scope' => 'openid',
                'state' => 'state-value',
                'code_challenge' => $this->codeChallenge(str_repeat('a', 43)),
                'code_challenge_method' => 'S256',
            ]));
            self::fail('A different loopback port must not match the registered redirect URI.');
        } catch (OAuthServerException $exception) {
            self::assertSame('invalid_client', $exception->getErrorType());
        }
    }

    public function test_it_accepts_an_exact_explicit_loopback_redirect(): void
    {
        $client = $this->makeClient([
            'redirect_uris' => ['http://127.0.0.1:8000/callback'],
        ]);

        $authorization = $this->server->validateAuthorizationRequest($this->authorizationRequest([
            'client_id' => $client->client_id,
            'response_type' => 'code',
            'redirect_uri' => 'http://127.0.0.1:8000/callback',
            'scope' => 'openid',
            'state' => 'state-value',
            'code_challenge' => $this->codeChallenge(str_repeat('a', 43)),
            'code_challenge_method' => 'S256',
        ]));

        self::assertSame('http://127.0.0.1:8000/callback', $authorization->getRedirectUri());
    }

    public function test_token_requests_require_a_code_verifier_for_confidential_clients(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $userUuid = User::query()->findOrFail($userId)->uuid;
        $code = $this->issueAuthorizationCode($client, $userUuid);
        $request = $this->authorizationCodeTokenRequest($client, $code, ['code_verifier' => '']);

        $this->expectException(OAuthServerException::class);

        $this->respondToTokenRequest($request);
    }
}
