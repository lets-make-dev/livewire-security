<?php

namespace MakeDev\LivewireSecurity\Support;

use Illuminate\Http\Request;

/**
 * Finds the address a ban should be keyed on, and decides whether that
 * address may be banned at all.
 *
 * Never trust the left end of X-Forwarded-For: with trusted proxies set to
 * '*' (Vapor, most PaaS) $request->ip() is that entry, and the client writes
 * it itself. `curl -H 'X-Forwarded-For: 10.0.0.1'` would make every request
 * look private and therefore unbannable. Each proxy APPENDS what it saw, so
 * only the right end is trustworthy.
 */
class ClientIp
{
    /**
     * Cloudflare edge ranges: always a shared edge, never one visitor.
     * Source: https://www.cloudflare.com/ips/
     *
     * @var list<string>
     */
    public const CLOUDFLARE_RANGES = [
        '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
        '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
        '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
        '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
        '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32',
        '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32',
    ];

    /**
     * The real visitor for this request, or null when it can't be told.
     * Null is never bannable, so an unknown visitor fails open.
     */
    public static function resolve(Request $request): ?string
    {
        $hop = self::vaporSourceIp($request) ?? $request->ip();

        if ($hop !== null && self::matchesAny($hop, (array) config('livewire-security.client_ip.edge_proxies', []))) {
            $hop = self::clientBehind($request, $hop);
        }

        if ($hop !== null && config('livewire-security.client_ip.cloudflare', true) && self::isCloudflare($hop)) {
            $cf = $request->headers->get('CF-Connecting-IP');

            if (is_string($cf) && filter_var($cf, FILTER_VALIDATE_IP)) {
                return $cf;
            }
        }

        return $hop !== null && filter_var($hop, FILTER_VALIDATE_IP) ? $hop : null;
    }

    /**
     * May this address be banned? Only a valid, public, non-edge address
     * that isn't on the never_ban list. Fail-open: this can only prevent a ban.
     */
    public static function isBannable(?string $ip): bool
    {
        if ($ip === null || ! filter_var($ip, FILTER_VALIDATE_IP)) {
            return false;
        }

        // Private (10/8, 172.16/12, 192.168/16, fc00::/7) and reserved
        // (127/8, 169.254/16, ::1, ...) addresses.
        if (! filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
            return false;
        }

        if (self::isCloudflare($ip)) {
            return false;
        }

        if (self::matchesAny($ip, (array) config('livewire-security.client_ip.edge_proxies', []))) {
            return false;
        }

        return ! self::matchesAny($ip, (array) config('livewire-security.never_ban', []));
    }

    public static function isCloudflare(string $ip): bool
    {
        return self::matchesAny($ip, self::CLOUDFLARE_RANGES);
    }

    /**
     * Does $ip equal one of $entries, or fall inside one of its CIDRs?
     *
     * @param  array<int, string>  $entries
     */
    public static function matchesAny(string $ip, array $entries): bool
    {
        foreach ($entries as $entry) {
            $entry = trim((string) $entry);

            if ($entry === '') {
                continue;
            }

            if (str_contains($entry, '/') ? self::inCidr($ip, $entry) : $entry === $ip) {
                return true;
            }
        }

        return false;
    }

    public static function inCidr(string $ip, string $cidr): bool
    {
        [$subnet, $bits] = array_pad(explode('/', $cidr, 2), 2, null);

        $ipBin = @inet_pton($ip);
        $subnetBin = @inet_pton((string) $subnet);

        if ($ipBin === false || $subnetBin === false || strlen($ipBin) !== strlen($subnetBin) || ! is_numeric($bits)) {
            return false;
        }

        $bits = max(0, min((int) $bits, strlen($ipBin) * 8));
        $wholeBytes = intdiv($bits, 8);
        $remBits = $bits % 8;

        if ($wholeBytes > 0 && substr($ipBin, 0, $wholeBytes) !== substr($subnetBin, 0, $wholeBytes)) {
            return false;
        }

        if ($remBits === 0) {
            return true;
        }

        $mask = (0xFF << (8 - $remBits)) & 0xFF;

        return (ord($ipBin[$wholeBytes]) & $mask) === (ord($subnetBin[$wholeBytes]) & $mask);
    }

    /**
     * The visitor one of our edge proxies forwarded: the X-Forwarded-For entry
     * just left of the edge when the edge itself is listed (the hop beyond it
     * appended it), otherwise the last entry (the one the edge appended).
     */
    private static function clientBehind(Request $request, string $edge): ?string
    {
        $hops = array_values(array_filter(array_map(
            'trim',
            explode(',', (string) $request->headers->get('X-Forwarded-For', ''))
        )));

        for ($i = count($hops) - 1; $i >= 0; $i--) {
            if ($hops[$i] === $edge) {
                return $i > 0 && filter_var($hops[$i - 1], FILTER_VALIDATE_IP) ? $hops[$i - 1] : null;
            }
        }

        $last = end($hops);

        return is_string($last) && filter_var($last, FILTER_VALIDATE_IP) ? $last : null;
    }

    /**
     * X-Vapor-Source-Ip, which vapor-core overwrites with API Gateway's
     * requestContext source IP, so the client cannot forge it.
     */
    private static function vaporSourceIp(Request $request): ?string
    {
        $trust = config('livewire-security.client_ip.trust_vapor_source_ip');

        if ($trust === null || $trust === '') {
            $trust = self::onVapor();
        }

        if (! filter_var($trust, FILTER_VALIDATE_BOOLEAN)) {
            return null;
        }

        $ip = $request->server('HTTP_X_VAPOR_SOURCE_IP');

        return is_string($ip) && filter_var($ip, FILTER_VALIDATE_IP) ? $ip : null;
    }

    private static function onVapor(): bool
    {
        if (class_exists(\Laravel\Vapor\Vapor::class) && method_exists(\Laravel\Vapor\Vapor::class, 'active')) {
            return \Laravel\Vapor\Vapor::active();
        }

        return isset($_ENV['VAPOR_SSM_PATH']) || getenv('VAPOR_SSM_PATH') !== false;
    }
}
