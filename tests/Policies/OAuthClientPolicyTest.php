<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Policies;

use Illuminate\Auth\Access\Gate;
use Illuminate\Container\Container;
use Illuminate\Contracts\Auth\Access\Gate as GateContract;
use Illuminate\Contracts\Auth\Authenticatable;
use PanelAuth\OAuthProvider\Policies\OAuthClientPolicy;
use PanelAuth\OAuthProvider\Tests\Support\DatabaseTestCase;
use PanelAuth\OAuthProvider\Tests\Support\PelicanUser;

final class OAuthClientPolicyTest extends DatabaseTestCase
{
    /** @var array<int, list<string>> */
    private array $grantedPermissions = [];

    /** @var array<int, bool> */
    private array $rootAdmins = [];

    protected function setUp(): void
    {
        parent::setUp();

        $this->grantedPermissions = [];
        $this->rootAdmins = [];

        $container = $this->capsule->getContainer();
        Container::setInstance($container);
        $gate = new Gate($container, static fn (): ?Authenticatable => null);

        foreach (['viewList', 'view', 'create', 'update', 'delete'] as $prefix) {
            $ability = $prefix.' oauthClient';
            $gate->define($ability, function (Authenticatable $user) use ($ability): bool {
                return in_array($ability, $this->grantedPermissions[(int) $user->getAuthIdentifier()] ?? [], true);
            });
        }

        $gate->before(function (Authenticatable $user): ?bool {
            return ($this->rootAdmins[(int) $user->getAuthIdentifier()] ?? false) ? true : null;
        });

        $container->instance(GateContract::class, $gate);
        $container->instance(Gate::class, $gate);
    }

    protected function tearDown(): void
    {
        Container::setInstance(null);

        parent::tearDown();
    }

    public function test_it_denies_every_action_without_permissions(): void
    {
        $user = $this->makeUser();
        $client = $this->makeClient();
        $policy = new OAuthClientPolicy;

        self::assertFalse($policy->viewAny($user));
        self::assertFalse($policy->view($user, $client));
        self::assertFalse($policy->create($user));
        self::assertFalse($policy->update($user, $client));
        self::assertFalse($policy->delete($user, $client));
        self::assertFalse($policy->deleteAny($user));
        self::assertFalse($policy->rotateSecret($user, $client));
    }

    public function test_it_maps_each_action_to_its_pelican_permission(): void
    {
        $user = $this->makeUser();
        $client = $this->makeClient();
        $policy = new OAuthClientPolicy;

        $this->grant($user, ['viewList oauthClient']);
        self::assertTrue($policy->viewAny($user));
        self::assertFalse($policy->view($user, $client));

        $this->grant($user, ['view oauthClient']);
        self::assertTrue($policy->view($user, $client));
        self::assertFalse($policy->create($user));

        $this->grant($user, ['create oauthClient']);
        self::assertTrue($policy->create($user));
        self::assertFalse($policy->update($user, $client));

        $this->grant($user, ['update oauthClient']);
        self::assertTrue($policy->update($user, $client));
        self::assertTrue($policy->rotateSecret($user, $client));
        self::assertFalse($policy->delete($user, $client));

        $this->grant($user, ['delete oauthClient']);
        self::assertTrue($policy->delete($user, $client));
        self::assertTrue($policy->deleteAny($user));
    }

    public function test_root_administrators_retain_access_through_the_gate_before_hook(): void
    {
        $user = $this->makeUser();
        $this->rootAdmins[(int) $user->getAuthIdentifier()] = true;
        $client = $this->makeClient();
        $policy = new OAuthClientPolicy;

        self::assertTrue($policy->viewAny($user));
        self::assertTrue($policy->view($user, $client));
        self::assertTrue($policy->create($user));
        self::assertTrue($policy->update($user, $client));
        self::assertTrue($policy->delete($user, $client));
        self::assertTrue($policy->deleteAny($user));
        self::assertTrue($policy->rotateSecret($user, $client));
    }

    public function test_permissions_do_not_leak_between_users(): void
    {
        $authorized = $this->makeUser();
        $unauthorized = $this->makeUser();
        $this->grant($authorized, ['viewList oauthClient', 'view oauthClient', 'create oauthClient', 'update oauthClient', 'delete oauthClient']);
        $client = $this->makeClient();
        $policy = new OAuthClientPolicy;

        self::assertTrue($policy->viewAny($authorized));
        self::assertFalse($policy->viewAny($unauthorized));
        self::assertFalse($policy->update($unauthorized, $client));
    }

    private function makeUser(): PelicanUser
    {
        return PelicanUser::query()->findOrFail($this->insertUser());
    }

    /** @param list<string> $permissions */
    private function grant(PelicanUser $user, array $permissions): void
    {
        $this->grantedPermissions[(int) $user->getAuthIdentifier()] = $permissions;
    }
}
