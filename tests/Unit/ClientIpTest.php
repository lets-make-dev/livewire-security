<?php

namespace MakeDev\LivewireSecurity\Tests\Unit;

use Illuminate\Http\Request;
use MakeDev\LivewireSecurity\Support\ClientIp;
use MakeDev\LivewireSecurity\Tests\TestCase;

class ClientIpTest extends TestCase
{
    /**
     * @param  array<string, string>  $server
     */
    private function request(array $server): Request
    {
        return Request::create('/', 'GET', [], [], [], $server);
    }

    public function test_on_vapor_the_source_ip_wins_over_a_forged_forwarded_for(): void
    {
        config(['livewire-security.client_ip.trust_vapor_source_ip' => true]);
        Request::setTrustedProxies(['0.0.0.0/0'], Request::HEADER_X_FORWARDED_FOR);

        $request = $this->request([
            'REMOTE_ADDR' => '127.0.0.1',
            'HTTP_X_FORWARDED_FOR' => '10.0.0.1, 203.0.113.50',
            'HTTP_X_VAPOR_SOURCE_IP' => '203.0.113.50',
        ]);

        $this->assertSame('10.0.0.1', $request->ip());
        $this->assertSame('203.0.113.50', ClientIp::resolve($request));

        Request::setTrustedProxies([], -1);
    }

    public function test_the_vapor_header_is_ignored_off_vapor(): void
    {
        $request = $this->request([
            'REMOTE_ADDR' => '198.51.100.9',
            'HTTP_X_VAPOR_SOURCE_IP' => '203.0.113.50',
        ]);

        $this->assertSame('198.51.100.9', ClientIp::resolve($request));
    }

    public function test_cf_connecting_ip_is_used_only_behind_a_cloudflare_edge(): void
    {
        $behindCloudflare = $this->request(['REMOTE_ADDR' => '172.64.1.1', 'HTTP_CF_CONNECTING_IP' => '203.0.113.50']);
        $direct = $this->request(['REMOTE_ADDR' => '198.51.100.9', 'HTTP_CF_CONNECTING_IP' => '203.0.113.50']);

        $this->assertSame('203.0.113.50', ClientIp::resolve($behindCloudflare));
        $this->assertSame('198.51.100.9', ClientIp::resolve($direct));
    }

    public function test_an_edge_proxy_hop_resolves_to_the_client_it_forwarded(): void
    {
        config(['livewire-security.client_ip.edge_proxies' => ['192.0.2.0/24']]);

        $request = $this->request([
            'REMOTE_ADDR' => '192.0.2.10',
            'HTTP_X_FORWARDED_FOR' => '10.9.9.9, 203.0.113.50',
        ]);

        $this->assertSame('203.0.113.50', ClientIp::resolve($request));
    }

    public function test_bannable_addresses(): void
    {
        $this->assertTrue(ClientIp::isBannable('203.0.113.50'));
        $this->assertTrue(ClientIp::isBannable('2001:db9::1'));

        $this->assertFalse(ClientIp::isBannable(null));
        $this->assertFalse(ClientIp::isBannable('not-an-ip'));
        $this->assertFalse(ClientIp::isBannable('127.0.0.1'));
        $this->assertFalse(ClientIp::isBannable('10.0.0.1'));
        $this->assertFalse(ClientIp::isBannable('192.168.65.1'));
        $this->assertFalse(ClientIp::isBannable('::1'));
        $this->assertFalse(ClientIp::isBannable('104.16.0.1'));
        $this->assertFalse(ClientIp::isBannable('2606:4700::1'));
    }

    public function test_cidr_matching(): void
    {
        $this->assertTrue(ClientIp::inCidr('172.70.1.1', '172.64.0.0/13'));
        $this->assertFalse(ClientIp::inCidr('172.72.0.1', '172.64.0.0/13'));
        $this->assertTrue(ClientIp::inCidr('2a06:98c7::1', '2a06:98c0::/29'));
        $this->assertFalse(ClientIp::inCidr('203.0.113.1', '2a06:98c0::/29'));
        $this->assertFalse(ClientIp::inCidr('203.0.113.1', 'garbage'));
    }
}
