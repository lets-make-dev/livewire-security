<?php

namespace MakeDev\LivewireSecurity\Tests\Feature;

use MakeDev\LivewireSecurity\BanManager;
use MakeDev\LivewireSecurity\Tests\TestCase;

class CommandsTest extends TestCase
{
    public function test_ban_status_and_unban(): void
    {
        $this->artisan('livewire-security:ban', ['ip' => self::ATTACKER, '--reason' => 'scanner'])->assertSuccessful();
        $this->assertTrue($this->app->make(BanManager::class)->isBanned(self::ATTACKER));

        $this->artisan('livewire-security:status', ['ip' => self::ATTACKER])
            ->expectsOutputToContain('scanner')
            ->assertSuccessful();

        $this->artisan('livewire-security:unban', ['ip' => self::ATTACKER])->assertSuccessful();
        $this->assertFalse($this->app->make(BanManager::class)->isBanned(self::ATTACKER));
    }

    public function test_ban_refuses_an_unbannable_address_without_force(): void
    {
        $this->artisan('livewire-security:ban', ['ip' => '10.0.0.1'])->assertFailed();
        $this->assertFalse($this->app->make(BanManager::class)->isBanned('10.0.0.1'));
    }

    public function test_status_lists_rule_modes(): void
    {
        $this->artisan('livewire-security:status')
            ->expectsOutputToContain('exploit payloads')
            ->assertSuccessful();
    }
}
