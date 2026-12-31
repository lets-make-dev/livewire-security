<?php

namespace MakeDev\LivewireSecurity;

use Illuminate\Http\Request;
use Throwable;

/**
 * Matches an exception against the configured tamper rules and turns a match
 * into a ban (or a log line, or nothing, per the rule's mode).
 */
class ExceptionMonitor
{
    public function __construct(protected BanManager $bans) {}

    /**
     * Returns true when the request's IP is now banned.
     */
    public function inspect(Throwable $e, Request $request): bool
    {
        foreach ((array) config('livewire-security.exceptions', []) as $class => $rule) {
            if (! is_string($class) || ! is_array($rule) || ! $e instanceof $class) {
                continue;
            }

            if (isset($rule['message']) && @preg_match((string) $rule['message'], $e->getMessage()) !== 1) {
                return false;
            }

            try {
                return $this->bans->offend(
                    $request,
                    rule: $class,
                    mode: (string) ($rule['mode'] ?? BanManager::OFF),
                    reason: (string) ($rule['reason'] ?? class_basename($class)),
                    threshold: max(1, (int) ($rule['threshold'] ?? 1)),
                    within: max(1, (int) ($rule['within'] ?? 3600)),
                );
            } catch (Throwable) {
                // A cache outage must not turn one error into two.
                return false;
            }
        }

        return false;
    }
}
