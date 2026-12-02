<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Services;

use Illuminate\Http\Request;
use Illuminate\Session\Store;
use PanelAuth\OAuthProvider\Services\AuthorizationRequestResumeStore;
use PanelAuth\OAuthProvider\Tests\Http\HttpTestCase;
use PHPUnit\Framework\Attributes\Test;

final class AuthorizationRequestResumeStoreTest extends HttpTestCase
{
    private const SESSION_KEY = 'oauth-provider.authorization_resume_requests';

    private const USER_UUID = '00000000-0000-4000-8000-000000000001';

    #[Test]
    public function reading_the_oldest_of_ten_pending_requests_does_not_evict_it(): void
    {
        $store = $this->app->make(AuthorizationRequestResumeStore::class);
        $request = $this->request();
        $requestIds = $this->createRequests($store, $request, 10);

        self::assertNotNull($store->find($request, $requestIds[0], self::USER_UUID));
        self::assertSame($requestIds, array_keys($request->session()->get(self::SESSION_KEY)));
    }

    #[Test]
    public function an_unknown_valid_request_id_does_not_evict_pending_requests(): void
    {
        $store = $this->app->make(AuthorizationRequestResumeStore::class);
        $request = $this->request();
        $requestIds = $this->createRequests($store, $request, 10);

        self::assertNull($store->find($request, str_repeat('f', 64), self::USER_UUID));
        self::assertSame($requestIds, array_keys($request->session()->get(self::SESSION_KEY)));
    }

    #[Test]
    public function creating_an_eleventh_request_evicts_the_oldest_and_keeps_ten_records(): void
    {
        $store = $this->app->make(AuthorizationRequestResumeStore::class);
        $request = $this->request();
        $requestIds = $this->createRequests($store, $request, 10);

        $eleventhId = $store->create($request, $this->parameters('state-10'), self::USER_UUID);
        $storedIds = array_keys($request->session()->get(self::SESSION_KEY));

        self::assertCount(10, $storedIds);
        self::assertSame(array_slice($requestIds, 1), array_slice($storedIds, 0, 9));
        self::assertSame($eleventhId, $storedIds[9]);
    }

    /** @return list<string> */
    private function createRequests(AuthorizationRequestResumeStore $store, Request $request, int $count): array
    {
        $requestIds = [];

        for ($index = 0; $index < $count; $index++) {
            $requestIds[] = $store->create($request, $this->parameters('state-'.$index), self::USER_UUID);
        }

        return $requestIds;
    }

    /** @return array<string, string> */
    private function parameters(string $state): array
    {
        return [
            'response_type' => 'code',
            'client_id' => str_repeat('a', 43),
            'redirect_uri' => 'https://client.example/callback',
            'scope' => 'openid profile email',
            'state' => $state,
            'code_challenge' => str_repeat('A', 43),
            'code_challenge_method' => 'S256',
        ];
    }

    private function request(): Request
    {
        $session = $this->app->make('session.store');
        self::assertInstanceOf(Store::class, $session);
        $session->start();
        $request = Request::create('/oauth/authorize');
        $request->setLaravelSession($session);

        return $request;
    }
}
