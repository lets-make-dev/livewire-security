<?php

namespace MakeDev\LivewireSecurity\Tests\Feature;

use Illuminate\Contracts\Http\Kernel;
use Illuminate\Session\Middleware\StartSession;
use MakeDev\LivewireSecurity\LivewireSecurityServiceProvider;
use MakeDev\LivewireSecurity\Tests\TestCase;

class MiddlewareOrderTest extends TestCase
{
    public function test_runs_right_after_start_session_and_before_csrf(): void
    {
        $web = array_values($this->app->make(Kernel::class)->getMiddlewareGroups()['web']);
        $session = array_search(StartSession::class, $web, true);

        $this->assertSame(
            array_values(LivewireSecurityServiceProvider::MIDDLEWARE),
            array_slice($web, $session + 1, 3),
        );

        $csrf = array_key_first(array_filter($web, fn ($m) => preg_match('/Csrf|Forgery/', $m) === 1));
        $this->assertGreaterThan($session + 3, $csrf);
    }

    public function test_insert_is_idempotent_and_falls_back_to_first(): void
    {
        $ours = array_values(LivewireSecurityServiceProvider::MIDDLEWARE);

        $twice = LivewireSecurityServiceProvider::insertIntoGroup(
            LivewireSecurityServiceProvider::insertIntoGroup(['A', StartSession::class, 'B'])
        );
        $this->assertSame(['A', StartSession::class, ...$ours, 'B'], $twice);

        $this->assertSame([...$ours, 'A'], LivewireSecurityServiceProvider::insertIntoGroup(['A']));
    }
}
