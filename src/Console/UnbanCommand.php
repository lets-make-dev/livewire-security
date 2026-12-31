<?php

namespace MakeDev\LivewireSecurity\Console;

use Illuminate\Console\Command;
use MakeDev\LivewireSecurity\BanManager;

class UnbanCommand extends Command
{
    protected $signature = 'livewire-security:unban {ip : The IP address to unban}';

    protected $description = 'Lift a ban';

    public function handle(BanManager $bans): int
    {
        $ip = (string) $this->argument('ip');

        if ($bans->unban($ip)) {
            $this->info("Unbanned {$ip}.");
        } else {
            $this->warn("{$ip} was not banned.");
        }

        return self::SUCCESS;
    }
}
