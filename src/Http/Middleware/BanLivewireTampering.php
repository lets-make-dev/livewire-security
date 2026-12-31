<?php

namespace MakeDev\LivewireSecurity\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use MakeDev\LivewireSecurity\BanManager;
use MakeDev\LivewireSecurity\ExceptionMonitor;
use Symfony\Component\HttpFoundation\Response;

/**
 * Bans clients whose request made Livewire throw a tamper-only exception.
 *
 * Reads the exception off the response rather than hooking the exception
 * handler: Laravel's routing pipeline attaches every exception it renders to
 * the response (withException), while a reportable() callback is skipped for
 * exceptions whose own report() returns true, which Livewire 4 does for
 * these in production.
 */
class BanLivewireTampering
{
    public function __construct(
        protected ExceptionMonitor $monitor,
        protected BanManager $bans,
    ) {}

    public function handle(Request $request, Closure $next): Response
    {
        $response = $next($request);

        $exception = property_exists($response, 'exception') ? $response->exception : null;

        if ($exception instanceof \Throwable && $this->monitor->inspect($exception, $request)) {
            return $this->bans->deny();
        }

        return $response;
    }
}
