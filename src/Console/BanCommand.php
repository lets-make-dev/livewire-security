<?php

namespace MakeDev\LivewireSecurity\Console;

use Illuminate\Console\Command;
use MakeDev\LivewireSecurity\BanManager;
use MakeDev\LivewireSecurity\Support\ClientIp;

class BanCommand extends Command
{
    protected $signature = 'livewire-security:ban
        {ip : The IP address to ban}
        {--days= : Ban length in days (default: the configured duration)}
        {--reason=manual ban : Why}
        {--force : Ban even an address the rules would never ban (private, edge, never_ban)}';

    protected $description = 'Ban an IP address by hand';

    public function handle(BanManager $bans): int
    {
        $ip = (string) $this->argument('ip');

        if (! filter_var($ip, FILTER_VALIDATE_IP)) {
            $this->error("[{$ip}] is not an IP address.");

            return self::FAILURE;
        }

        if (! ClientIp::isBannable($ip) && ! $this->option('force')) {
            $this->error("[{$ip}] is private, a shared edge, or on never_ban; banning it could block everyone behind it. Use --force to ban it anyway.");

            return self::FAILURE;
        }

        $days = $this->option('days');
        $seconds = $days !== null ? (int) round((float) $days * 86400) : null;

        $bans->ban($ip, 'manual', (string) $this->option('reason'), null, $seconds);

        $this->info("Banned {$ip}.");

        return self::SUCCESS;
    }
}
