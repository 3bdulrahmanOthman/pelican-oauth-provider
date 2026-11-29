<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Services;

use DateTimeImmutable;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Facade;
use Illuminate\Support\Facades\Schema;
use League\OAuth2\Server\Exception\OAuthServerException;
use PanelAuth\OAuthProvider\Models\AccessToken;
use PanelAuth\OAuthProvider\Models\AuthorizationCode;
use PanelAuth\OAuthProvider\Repositories\AuthCodeRepository;
use PanelAuth\OAuthProvider\Services\OAuthContext;
use PanelAuth\OAuthProvider\Services\OAuthReplayRevocationService;
use PanelAuth\OAuthProvider\Services\OAuthTokenExchange;
use PanelAuth\OAuthProvider\Services\TokenFamilyService;
use PanelAuth\OAuthProvider\Tests\Support\DatabaseTestCase;
use RuntimeException;
use Throwable;

final class OAuthTokenExchangeTest extends DatabaseTestCase
{
    private OAuthContext $context;

    private OAuthTokenExchange $exchange;

    protected function setUp(): void
    {
        parent::setUp();

        $this->context = new OAuthContext;
        $this->exchange = new OAuthTokenExchange($this->context, new OAuthReplayRevocationService(new TokenFamilyService));
    }

    public function test_it_runs_the_exchange_in_one_transaction_and_clears_request_state(): void
    {
        $result = $this->exchange->run(function (): string {
            self::assertSame(1, DB::transactionLevel());
            $this->context->queueRefreshFamilyRevocation('00000000-0000-4000-8000-000000000001');

            return 'issued';
        });

        self::assertSame('issued', $result);
        self::assertSame([], $this->context->pendingRefreshFamilies());
        self::assertSame(0, DB::transactionLevel());
    }

    public function test_it_rolls_back_new_tokens_then_revokes_the_family_in_a_new_transaction(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $familyId = '00000000-0000-4000-8000-000000000001';
        $existing = $this->makeAccessToken($client->id, $userId, ['refresh_family_id' => $familyId]);

        try {
            $this->exchange->run(function () use ($client, $userId, $familyId): void {
                $this->makeAccessToken($client->id, $userId, [
                    'jti' => 'rolled-back-token',
                    'refresh_family_id' => $familyId,
                ]);
                $this->context->queueRefreshFamilyRevocation($familyId);

                throw new RuntimeException('Exchange failed.');
            });
            self::fail('The exchange failure must propagate.');
        } catch (RuntimeException $exception) {
            self::assertSame('Exchange failed.', $exception->getMessage());
        }

        self::assertSame(1, AccessToken::query()->where('refresh_family_id', $familyId)->count());
        self::assertNotNull($existing->refresh()->revoked_at);
        self::assertSame(0, DB::transactionLevel());
    }

    public function test_authorization_code_replay_rolls_back_tokens_and_revokes_all_issued_families(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $code = $this->makeAuthorizationCode($client->id, $userId);
        $familyId = '00000000-0000-4000-8000-000000000001';
        $existing = $this->makeAccessToken($client->id, $userId, [
            'jti' => 'winning-access-token',
            'authorization_code_id' => $code->id,
            'refresh_family_id' => $familyId,
        ]);
        $existingRefresh = $this->makeRefreshToken($client->id, $userId, ['refresh_family_id' => $familyId]);
        Schema::getConnection()->table('oauth_provider_authorization_codes')
            ->where('id', $code->id)
            ->update(['consumed_at' => Date::now()]);
        $repository = new AuthCodeRepository($this->context);

        try {
            $this->exchange->run(function () use ($client, $userId, $code, $familyId, $repository): void {
                $this->context->setValidatedAuthorizationCode($code->id, null, new DateTimeImmutable);
                $this->makeAccessToken($client->id, $userId, [
                    'jti' => 'losing-access-token',
                    'authorization_code_id' => $code->id,
                    'refresh_family_id' => $familyId,
                ]);
                $repository->revokeAuthCode('raw-authorization-code');
            });
            self::fail('A losing authorization code exchange must fail.');
        } catch (OAuthServerException $exception) {
            self::assertSame('invalid_grant', $exception->getPayload()['error']);
        }

        self::assertSame(1, AccessToken::query()->where('authorization_code_id', $code->id)->count());
        self::assertNotNull($existing->refresh()->revoked_at);
        self::assertNotNull($existingRefresh->refresh()->revoked_at);
        self::assertNotNull($code->refresh()->revoked_at);
        self::assertNotNull($code->refresh()->consumed_at);
    }

    public function test_revocation_failure_does_not_replace_the_original_exchange_exception(): void
    {
        Schema::drop('oauth_provider_token_families');
        $original = OAuthServerException::invalidGrant('Authorization code has already been used.');

        try {
            $this->exchange->run(function () use ($original): void {
                $this->context->queueAuthorizationCodeRevocation(1);

                throw $original;
            });
            self::fail('The original exchange exception must propagate.');
        } catch (Throwable $exception) {
            self::assertSame($original, $exception);
        }

        self::assertSame([], $this->context->pendingAuthorizationCodes());
        self::assertSame([], $this->context->pendingRefreshFamilies());
        self::assertSame(0, DB::transactionLevel());
    }

    public function test_logging_failure_does_not_replace_the_original_exchange_exception(): void
    {
        $logger = new class
        {
            /** @var list<array{message: string, context: array<string, mixed>}> */
            public array $errors = [];

            public function error(string $message, array $context = []): void
            {
                $this->errors[] = ['message' => $message, 'context' => $context];

                throw new RuntimeException('Injected logger failure.');
            }
        };
        $this->capsule->getContainer()->instance('log', $logger);
        Facade::clearResolvedInstance('log');
        Schema::drop('oauth_provider_token_families');
        $original = OAuthServerException::invalidGrant('Authorization code has already been used.');

        try {
            $this->exchange->run(function () use ($original): void {
                $this->context->queueAuthorizationCodeRevocation(1);

                throw $original;
            });
            self::fail('The original exchange exception must propagate.');
        } catch (Throwable $exception) {
            self::assertSame($original, $exception);
        }

        self::assertCount(1, $logger->errors);
        self::assertSame('OAuth replay revocation failed after an exchange error.', $logger->errors[0]['message']);
        self::assertSame(['exception'], array_keys($logger->errors[0]['context']));
        self::assertIsString($logger->errors[0]['context']['exception']);
        self::assertSame([], $this->context->pendingAuthorizationCodes());
        self::assertSame(0, DB::transactionLevel());
    }

    public function test_a_successful_code_consumption_and_token_persistence_commit_together(): void
    {
        $client = $this->makeClient();
        $userId = $this->insertUser();
        $code = $this->makeAuthorizationCode($client->id, $userId);
        $repository = new AuthCodeRepository($this->context);

        $this->exchange->run(function () use ($client, $userId, $code, $repository): void {
            $this->context->setValidatedAuthorizationCode($code->id, 'nonce-value', new DateTimeImmutable);
            $this->makeAccessToken($client->id, $userId, [
                'jti' => 'committed-access-token',
                'authorization_code_id' => $code->id,
                'refresh_family_id' => $this->context->requireRefreshFamilyId(),
            ]);
            $this->makeRefreshToken($client->id, $userId, [
                'refresh_family_id' => $this->context->requireRefreshFamilyId(),
            ]);
            $repository->revokeAuthCode('raw-authorization-code');
        });

        self::assertSame(1, AccessToken::query()->where('jti_hash', hash('sha256', 'committed-access-token'))->count());
        self::assertSame(1, AuthorizationCode::query()->whereKey($code->id)->whereNotNull('consumed_at')->count());
        self::assertSame(0, DB::transactionLevel());
    }
}
