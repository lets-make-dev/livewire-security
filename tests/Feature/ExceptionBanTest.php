<?php

namespace MakeDev\LivewireSecurity\Tests\Feature;

use Livewire\Exceptions\MethodNotFoundException;
use Livewire\Exceptions\MissingRulesException;
use Livewire\Exceptions\PublicPropertyNotFoundException;
use Livewire\Features\SupportLockedProperties\CannotUpdateLockedPropertyException;
use Livewire\Mechanisms\HandleComponents\CorruptComponentPayloadException;
use MakeDev\LivewireSecurity\BanManager;
use MakeDev\LivewireSecurity\Tests\TestCase;

class ExceptionBanTest extends TestCase
{
    private function boom(string $class, string $ip = self::ATTACKER)
    {
        return $this->fromIp($ip)->get('/boom/'.urlencode($class));
    }

    private function banned(string $ip = self::ATTACKER): bool
    {
        return $this->app->make(BanManager::class)->isBanned($ip);
    }

    public function test_a_locked_property_write_bans_on_the_first_one(): void
    {
        $this->boom(CannotUpdateLockedPropertyException::class);

        $this->assertTrue($this->banned());
        $this->fromIp(self::ATTACKER)->get('/page')->assertStatus(403);
    }

    public function test_method_probes_ban_at_the_threshold(): void
    {
        $this->boom(MethodNotFoundException::class);
        $this->boom(MethodNotFoundException::class);
        $this->assertFalse($this->banned());

        $this->boom(MethodNotFoundException::class);
        $this->assertTrue($this->banned());
    }

    public function test_offenses_are_counted_per_ip(): void
    {
        $this->boom(CorruptComponentPayloadException::class, '198.51.100.1');
        $this->boom(CorruptComponentPayloadException::class, '198.51.100.2');
        $this->boom(CorruptComponentPayloadException::class, '198.51.100.3');

        $this->assertFalse($this->banned('198.51.100.1'));
        $this->assertFalse($this->banned('198.51.100.3'));
    }

    public function test_a_named_unknown_property_counts_but_an_empty_one_does_not(): void
    {
        $this->propertyName = '';
        $this->boom(PublicPropertyNotFoundException::class);
        $this->boom(PublicPropertyNotFoundException::class);
        $this->boom(PublicPropertyNotFoundException::class);
        $this->assertFalse($this->banned());

        $this->propertyName = 'isAdmin';
        $this->boom(PublicPropertyNotFoundException::class);
        $this->boom(PublicPropertyNotFoundException::class);
        $this->assertTrue($this->banned());
    }

    public function test_missing_rules_is_only_logged_by_default(): void
    {
        $this->boom(MissingRulesException::class);

        $this->assertFalse($this->banned());
    }

    public function test_unrelated_exceptions_are_ignored(): void
    {
        $this->boom(\RuntimeException::class);

        $this->assertFalse($this->banned());
    }
}
