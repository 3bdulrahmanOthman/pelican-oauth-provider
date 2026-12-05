<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Support;

use Illuminate\Cache\ArrayStore;
use Illuminate\Contracts\Cache\Lock;
use Illuminate\Contracts\Cache\LockProvider;
use Illuminate\Contracts\Cache\Store;

/**
 * A test-only cache store whose lock fails for the first N real acquisition
 * attempts. It lets an isolated test prove that the key store polls a
 * contended lock for a bounded time and succeeds once the owner releases it,
 * without needing two PHP processes.
 */
final class DelayedLockStore implements LockProvider, Store
{
    private ArrayStore $store;

    public function __construct(private readonly int $unavailableAttempts)
    {
        // The inner lock provider always succeeds; only this wrapper delays.
        $this->store = new class extends ArrayStore
        {
            public function lock($name, $seconds = 0, $owner = null): Lock
            {
                return new ImmediateLock(parent::lock($name, $seconds, $owner));
            }
        };
    }

    public function get($key)
    {
        return $this->store->get($key);
    }

    public function many(array $keys): array
    {
        return $this->store->many($keys);
    }

    public function put($key, $value, $seconds)
    {
        return $this->store->put($key, $value, $seconds);
    }

    public function putMany(array $values, $seconds)
    {
        return $this->store->putMany($values, $seconds);
    }

    public function increment($key, $value = 1)
    {
        return $this->store->increment($key, $value);
    }

    public function decrement($key, $value = 1)
    {
        return $this->store->decrement($key, $value);
    }

    public function forever($key, $value)
    {
        return $this->store->forever($key, $value);
    }

    public function forget($key)
    {
        return $this->store->forget($key);
    }

    public function flush()
    {
        return $this->store->flush();
    }

    public function getPrefix()
    {
        return $this->store->getPrefix();
    }

    public function lock($name, $seconds = 0, $owner = null): Lock
    {
        return new DelayedLock($this->store->lock($name, $seconds, $owner), $this->unavailableAttempts);
    }

    public function restoreLock($name, $owner): Lock
    {
        return $this->lock($name, 0, $owner);
    }
}

final class ImmediateLock implements Lock
{
    public function __construct(private readonly Lock $lock) {}

    public function get($callback = null)
    {
        return $this->lock->get($callback);
    }

    public function block($seconds, $callback = null)
    {
        return $this->lock->block($seconds, $callback);
    }

    public function release()
    {
        return $this->lock->release();
    }

    public function owner()
    {
        return $this->lock->owner();
    }

    public function forceRelease()
    {
        return $this->lock->forceRelease();
    }
}

final class DelayedLock implements Lock
{
    private int $remaining;

    public function __construct(private readonly Lock $lock, int $unavailableAttempts)
    {
        $this->remaining = $unavailableAttempts;
    }

    public function get($callback = null)
    {
        if ($this->remaining > 0) {
            $this->remaining--;

            return false;
        }

        return $this->lock->get($callback);
    }

    public function block($seconds, $callback = null)
    {
        return $this->get($callback);
    }

    public function release()
    {
        return $this->lock->release();
    }

    public function owner()
    {
        return $this->lock->owner();
    }

    public function forceRelease()
    {
        return $this->lock->forceRelease();
    }
}
