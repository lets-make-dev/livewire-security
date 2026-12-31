<?php

namespace MakeDev\LivewireSecurity\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use MakeDev\LivewireSecurity\BanManager;
use MakeDev\LivewireSecurity\Support\ClientIp;
use Symfony\Component\HttpFoundation\Response;

/**
 * Refuses every request from a banned IP. Never bans by itself.
 */
class BlockBannedIps
{
    public function __construct(protected BanManager $bans) {}

    public function handle(Request $request, Closure $next): Response
    {
        if (! config('livewire-security.enabled', true)) {
            return $next($request);
        }

        $ip = ClientIp::resolve($request);

        if ($ip !== null && $this->bans->isBanned($ip) && ! $this->bans->isExempt($request, $ip)) {
            return $this->bans->deny();
        }

        return $next($request);
    }
}
