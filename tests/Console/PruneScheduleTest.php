<?php

declare(strict_types=1);

namespace PanelAuth\OAuthProvider\Tests\Console;

use Illuminate\Console\Scheduling\Event;
use Illuminate\Console\Scheduling\Schedule;
use PanelAuth\OAuthProvider\Tests\Http\HttpTestCase;
use PHPUnit\Framework\Attributes\Test;

final class PruneScheduleTest extends HttpTestCase
{
    #[Test]
    public function daily_pruning_is_scheduled_without_overlapping(): void
    {
        $schedule = $this->app->make(Schedule::class);
        $events = array_values(array_filter(
            $schedule->events(),
            static fn (Event $event): bool => str_contains((string) $event->command, 'oauth-provider:prune'),
        ));

        self::assertCount(1, $events);
        self::assertSame('0 0 * * *', $events[0]->expression);
        self::assertTrue($events[0]->withoutOverlapping);
    }
}
