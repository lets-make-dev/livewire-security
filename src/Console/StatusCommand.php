<?php

namespace MakeDev\LivewireSecurity\Console;

use Illuminate\Console\Command;
use MakeDev\LivewireSecurity\BanManager;
use MakeDev\LivewireSecurity\Support\ClientIp;

class StatusCommand extends Command
{
    protected $signature = 'livewire-security:status {ip? : Show the ban on this IP}';

    protected $description = 'Show the rule modes, or whether an IP is banned and why';

    public function handle(BanManager $bans): int
    {
        $ip = $this->argument('ip');

        if ($ip !== null) {
            return $this->showIp($bans, (string) $ip);
        }

        $this->components->twoColumnDetail('enabled', config('livewire-security.enabled', true) ? 'yes' : '<fg=red>no</>');
        $this->components->twoColumnDetail('dry run', config('livewire-security.dry_run', false) ? '<fg=yellow>yes (bans are only logged)</>' : 'no');
        $this->components->twoColumnDetail('cache store', (string) (config('livewire-security.ban.cache_store') ?? config('cache.default')));
        $this->components->twoColumnDetail('middleware groups', implode(', ', (array) config('livewire-security.middleware_groups', [])) ?: '(none: register it yourself)');

        $this->newLine();
        $this->components->twoColumnDetail('<fg=gray>rule</>', '<fg=gray>mode</>');
        $this->components->twoColumnDetail('exploit payloads', $bans->effectiveMode(config('livewire-security.payloads.mode')));

        foreach ((array) config('livewire-security.exceptions', []) as $class => $rule) {
            $threshold = (int) ($rule['threshold'] ?? 1);
            $this->components->twoColumnDetail(
                class_basename((string) $class),
                $bans->effectiveMode($rule['mode'] ?? null).($threshold > 1 ? " after {$threshold}" : ''),
            );
        }

        return self::SUCCESS;
    }

    protected function showIp(BanManager $bans, string $ip): int
    {
        if (! filter_var($ip, FILTER_VALIDATE_IP)) {
            $this->error("[{$ip}] is not an IP address.");

            return self::FAILURE;
        }

        $this->components->twoColumnDetail('bannable', ClientIp::isBannable($ip) ? 'yes' : 'no (private, shared edge or never_ban)');

        $details = $bans->details($ip);

        if ($details === null) {
            $this->components->twoColumnDetail('banned', 'no');

            return self::SUCCESS;
        }

        $this->components->twoColumnDetail('banned', '<fg=red>yes</>');

        foreach ($details as $key => $value) {
            $this->components->twoColumnDetail(str_replace('_', ' ', (string) $key), (string) $value);
        }

        return self::SUCCESS;
    }
}
