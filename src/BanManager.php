<?php

namespace MakeDev\LivewireSecurity;

use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Illuminate\Contracts\Cache\Repository;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use MakeDev\LivewireSecurity\Support\ClientIp;
use Symfony\Component\HttpFoundation\Response;
use Throwable;

/**
 * Stores, checks and lifts bans, and is the single place a rule match turns
 * into a ban, a log line, or nothing.
 */
class BanManager
{
    public const BAN = 'ban';

    public const LOG = 'log';

    public const OFF = 'off';

    public function __construct(
        protected CacheFactory $cache,
        protected AuthFactory $auth,
    ) {}

    /**
     * A rule matched this request. Depending on the rule's mode (and the
     * master switches) ban the visitor, log the would-be ban, or do nothing.
     * Returns true when the IP is now banned and the request should be denied.
     */
    public function offend(Request $request, string $rule, string $mode, string $reason, int $threshold = 1, int $within = 3600): bool
    {
        $mode = $this->effectiveMode($mode);

        if ($mode === self::OFF) {
            return false;
        }

        $ip = ClientIp::resolve($request);

        if ($this->isExempt($request, $ip)) {
            return false;
        }

        if ($threshold > 1) {
            $count = $this->countOffense($ip, $rule, $within);

            if ($count < $threshold) {
                return false;
            }

            $reason .= " ({$count}x within ".intdiv($within, 60).' min)';
        }

        if ($mode === self::LOG) {
            $this->logOnly($request, $ip, $rule, $reason);

            return false;
        }

        $this->ban($ip, $rule, $reason, $request);

        return true;
    }

    /**
     * Ban $ip for the configured duration (or $seconds). Reports the ban
     * unless the IP was already banned, so a batch of offenses in one Livewire
     * request reports once.
     */
    public function ban(string $ip, string $rule, string $reason, ?Request $request = null, ?int $seconds = null): void
    {
        $seconds ??= (int) config('livewire-security.ban.duration', 2_592_000);
        $alreadyBanned = $this->isBanned($ip);

        $this->store()->put($this->banKey($ip), [
            'rule' => $rule,
            'reason' => $reason,
            'banned_at' => now()->toIso8601String(),
            'expires_at' => now()->addSeconds($seconds)->toIso8601String(),
        ], $seconds);

        if (! $alreadyBanned) {
            $this->report('banned', $ip, $rule, $reason, $request, $seconds);
        }
    }

    public function unban(string $ip): bool
    {
        $wasBanned = $this->isBanned($ip);

        $this->store()->forget($this->banKey($ip));

        return $wasBanned;
    }

    public function isBanned(string $ip): bool
    {
        return $this->store()->has($this->banKey($ip));
    }

    /**
     * What we stored about the ban: rule, reason, banned_at, expires_at.
     * Bans written by other code under the same key may hold just `true`.
     *
     * @return array<string, string>|null
     */
    public function details(string $ip): ?array
    {
        $value = $this->store()->get($this->banKey($ip));

        if ($value === null) {
            return null;
        }

        return is_array($value) ? $value : ['rule' => 'unknown', 'reason' => 'set outside livewire-security'];
    }

    /**
     * Never banned and never blocked: a signed-in user on an exempt guard, or
     * an address that isn't bannable (private, edge, never_ban). Fails open.
     */
    public function isExempt(Request $request, ?string $ip): bool
    {
        if (! ClientIp::isBannable($ip)) {
            return true;
        }

        foreach ((array) config('livewire-security.exempt_guards', []) as $guard) {
            try {
                if ($this->auth->guard($guard)->check()) {
                    return true;
                }
            } catch (Throwable) {
                // Unknown guard or no session yet: not exempt on this guard.
            }
        }

        return false;
    }

    public function deny(): Response
    {
        return response('', (int) config('livewire-security.ban.status', 403));
    }

    /**
     * The mode a rule actually runs in once the master switches apply.
     */
    public function effectiveMode(?string $mode): string
    {
        if (! config('livewire-security.enabled', true)) {
            return self::OFF;
        }

        $mode = strtolower(trim((string) $mode));

        if (! in_array($mode, [self::BAN, self::LOG], true)) {
            return self::OFF;
        }

        return $mode === self::BAN && config('livewire-security.dry_run', false) ? self::LOG : $mode;
    }

    /**
     * Count this offense in a fixed window that starts at the first one.
     */
    protected function countOffense(string $ip, string $rule, int $within): int
    {
        $key = 'livewire-security:offense:'.md5($rule).':'.$ip;
        $store = $this->store();

        $store->add($key, 0, $within);

        return (int) $store->increment($key);
    }

    protected function logOnly(Request $request, string $ip, string $rule, string $reason): void
    {
        // Once per IP per rule per hour.
        if ($this->store()->add('livewire-security:logged:'.md5($rule).':'.$ip, true, 3600)) {
            $this->report('would ban (log only)', $ip, $rule, $reason, $request);
        }
    }

    protected function report(string $action, string $ip, string $rule, string $reason, ?Request $request, ?int $seconds = null): void
    {
        $context = array_filter([
            'ip' => $ip,
            'rule' => $rule,
            'reason' => $reason,
            'days' => $seconds ? round($seconds / 86400, 1) : null,
            'method' => $request?->method(),
            'host' => $request?->getHost(),
            'path' => $request ? '/'.ltrim($request->path(), '/') : null,
            'user_agent' => $request?->userAgent(),
        ], fn ($value) => $value !== null);

        $message = "[livewire-security] {$action}: {$reason}";

        try {
            Log::channel(config('livewire-security.log_channel'))->warning($message, $context);
        } catch (Throwable) {
            // Logging must never break the request.
        }

        if (config('livewire-security.report', true)) {
            report(new IpBanned($message.' | '.http_build_query($context, '', ' '), $context));
        }
    }

    protected function banKey(string $ip): string
    {
        return str_replace('{ip}', $ip, (string) config('livewire-security.ban.key', 'livewire-security:ban:{ip}'));
    }

    protected function store(): Repository
    {
        return $this->cache->store(config('livewire-security.ban.cache_store'));
    }
}
