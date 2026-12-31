<?php

namespace MakeDev\LivewireSecurity\Tests\Feature;

use Illuminate\Foundation\Auth\User;
use MakeDev\LivewireSecurity\BanManager;
use MakeDev\LivewireSecurity\Tests\TestCase;

class PayloadBanTest extends TestCase
{
    private const EXPLOIT = '{"components":[{"snapshot":"{\"data\":{\"p\":\"O:38:\\\\\"Illuminate\\\\\\\\Broadcasting\\\\\\\\BroadcastEvent\\\\\":1:{}\"}}","updates":{},"calls":[]}]}';

    private const BENIGN = '{"_token":"x","components":[{"snapshot":"{\"data\":{\"email\":\"a@example.com\"},\"memo\":{\"name\":\"contact-form\"},\"checksum\":\"abc\"}","updates":{"message":"Hi, 50% off?"},"calls":[{"method":"submit","params":[]}]}]}';

    private function postRaw(string $body, string $ip = self::ATTACKER)
    {
        return $this->call('POST', '/livewire/update', [], [], [], [
            'REMOTE_ADDR' => $ip,
            'CONTENT_TYPE' => 'application/json',
        ], $body);
    }

    private function bans(): BanManager
    {
        return $this->app->make(BanManager::class);
    }

    public function test_a_serialized_object_payload_bans_and_blocks_the_ip(): void
    {
        $this->postRaw(self::EXPLOIT)->assertStatus(403);

        $this->assertTrue($this->bans()->isBanned(self::ATTACKER));
        $this->fromIp(self::ATTACKER)->get('/page')->assertStatus(403);
        $this->fromIp('198.51.100.7')->get('/page')->assertOk();
    }

    public function test_an_out_of_band_callback_host_bans(): void
    {
        $this->postRaw('{"updates":{"url":"http://x1y2.oast.fun/a"}}')->assertStatus(403);

        $this->assertSame('payloads', $this->bans()->details(self::ATTACKER)['rule']);
    }

    public function test_a_form_encoded_payload_is_decoded_before_matching(): void
    {
        $this->call('POST', '/livewire/update', [], [], [], [
            'REMOTE_ADDR' => self::ATTACKER,
            'CONTENT_TYPE' => 'application/x-www-form-urlencoded',
        ], 'q=O%3A40%3A%22Illuminate%5CBroadcasting%5CPendingBroadcast%22%3A0%3A%7B%7D')->assertStatus(403);
    }

    public function test_a_normal_livewire_request_passes(): void
    {
        $this->postRaw(self::BENIGN)->assertOk();

        $this->assertFalse($this->bans()->isBanned(self::ATTACKER));
    }

    public function test_multipart_uploads_are_not_scanned(): void
    {
        $this->call('POST', '/livewire/update', [], [], [], [
            'REMOTE_ADDR' => self::ATTACKER,
            'CONTENT_TYPE' => 'multipart/form-data; boundary=x',
        ], 'oast.fun')->assertOk();
    }

    public function test_private_addresses_are_never_banned(): void
    {
        $this->postRaw(self::EXPLOIT, '10.1.2.3')->assertOk();

        $this->assertFalse($this->bans()->isBanned('10.1.2.3'));
    }

    public function test_never_ban_entries_accept_cidrs(): void
    {
        config(['livewire-security.never_ban' => ['203.0.113.0/24']]);

        $this->postRaw(self::EXPLOIT)->assertOk();
        $this->assertFalse($this->bans()->isBanned(self::ATTACKER));
    }

    public function test_signed_in_users_are_never_banned_or_blocked(): void
    {
        $user = new User;
        $user->id = 1;

        $this->actingAs($user);
        $this->postRaw(self::EXPLOIT)->assertOk();
        $this->assertFalse($this->bans()->isBanned(self::ATTACKER));

        $this->bans()->ban(self::ATTACKER, 'manual', 'stale ban');
        $this->fromIp(self::ATTACKER)->get('/page')->assertOk();
    }

    public function test_log_mode_lets_the_request_through_without_banning(): void
    {
        config(['livewire-security.payloads.mode' => 'log']);

        $this->postRaw(self::EXPLOIT)->assertOk();
        $this->assertFalse($this->bans()->isBanned(self::ATTACKER));
    }

    public function test_dry_run_downgrades_ban_to_log_but_still_enforces_existing_bans(): void
    {
        config(['livewire-security.dry_run' => true]);

        $this->postRaw(self::EXPLOIT)->assertOk();
        $this->assertFalse($this->bans()->isBanned(self::ATTACKER));

        $this->bans()->ban(self::ATTACKER, 'manual', 'earlier ban');
        $this->fromIp(self::ATTACKER)->get('/page')->assertStatus(403);
    }

    public function test_disabled_turns_everything_off(): void
    {
        config(['livewire-security.enabled' => false]);
        $this->bans()->ban(self::ATTACKER, 'manual', 'earlier ban');

        $this->fromIp(self::ATTACKER)->get('/page')->assertOk();
        $this->postRaw(self::EXPLOIT)->assertOk();
    }

    public function test_extra_tokens_are_matched(): void
    {
        config(['livewire-security.payloads.extra_tokens' => ['evil-gadget']]);

        $this->postRaw('{"updates":{"x":"EVIL-GADGET"}}')->assertStatus(403);
    }
}
