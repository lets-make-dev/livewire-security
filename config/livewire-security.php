<?php

use Livewire\Exceptions\MethodNotFoundException;
use Livewire\Exceptions\MissingRulesException;
use Livewire\Exceptions\NonPublicComponentMethodCall;
use Livewire\Exceptions\PublicPropertyNotFoundException;
use Livewire\Features\SupportLockedProperties\CannotUpdateLockedPropertyException;
use Livewire\Mechanisms\HandleComponents\CorruptComponentPayloadException;

return [

    /*
    |--------------------------------------------------------------------------
    | Master switches
    |--------------------------------------------------------------------------
    |
    | enabled: false turns every rule off and stops enforcing existing bans.
    | dry_run: true downgrades every rule set to 'ban' to 'log', so you can
    | watch what would be banned before enforcing it. Existing bans are still
    | enforced while dry_run is on; set enabled to false to stop that too.
    |
    */

    'enabled' => (bool) env('LIVEWIRE_SECURITY_ENABLED', true),

    'dry_run' => (bool) env('LIVEWIRE_SECURITY_DRY_RUN', false),

    /*
    |--------------------------------------------------------------------------
    | Middleware
    |--------------------------------------------------------------------------
    |
    | BlockBannedIps, BanExploitPayloads and BanLivewireTampering are inserted
    | into these groups right after StartSession: the session (and so the
    | signed-in exemption) exists, and they run before CSRF and your own web
    | middleware, which would otherwise reject a probe before it is banned.
    |
    | Livewire's /livewire/update, upload and preview routes all run the
    | 'web' group, so the default covers them. Set to [] to register them
    | yourself, in this order (aliases:
    | livewire-security.block, livewire-security.payloads,
    | livewire-security.tampering).
    |
    */

    'middleware_groups' => ['web'],

    /*
    |--------------------------------------------------------------------------
    | Bans
    |--------------------------------------------------------------------------
    |
    | duration: seconds a ban lasts (default 30 days).
    | cache_store: null uses the default store. Use a shared store (redis,
    | database, dynamodb) in production: an array/file store per server or per
    | Lambda means a ban only applies where it was set.
    | key: the cache key a ban is stored under. Change it to share bans with
    | other middleware that reads the same key, e.g. 'banned_ip:{ip}'.
    | status: HTTP status sent to a banned IP.
    |
    */

    'ban' => [
        'duration' => (int) env('LIVEWIRE_SECURITY_BAN_SECONDS', 60 * 60 * 24 * 30),
        'cache_store' => env('LIVEWIRE_SECURITY_CACHE_STORE'),
        'key' => 'livewire-security:ban:{ip}',
        'status' => 403,
    ],

    /*
    |--------------------------------------------------------------------------
    | Who is never banned
    |--------------------------------------------------------------------------
    |
    | Private, loopback and reserved addresses, Cloudflare's shared edge ranges
    | and the edge_proxies below are never banned: banning one would take out
    | everyone behind it. Add your office or monitoring IPs (or CIDRs) here.
    |
    | Signed-in users on these guards are never banned and never blocked, so a
    | stale ban can't lock an admin out.
    |
    */

    'never_ban' => array_values(array_filter(array_map(
        'trim',
        explode(',', (string) env('LIVEWIRE_SECURITY_NEVER_BAN', ''))
    ))),

    'exempt_guards' => ['web'],

    /*
    |--------------------------------------------------------------------------
    | Client IP
    |--------------------------------------------------------------------------
    |
    | Bans are keyed on the real visitor, never on the left end of
    | X-Forwarded-For, which the client writes itself.
    |
    | trust_vapor_source_ip: on Laravel Vapor, use X-Vapor-Source-Ip, which
    | vapor-core fills from API Gateway and the client cannot forge. null =
    | automatic (on when running on Vapor).
    |
    | cloudflare: when the connecting hop is a Cloudflare edge, use
    | CF-Connecting-IP. Only honored from a verified Cloudflare edge address,
    | so a request that skips Cloudflare can't plant the header.
    |
    | edge_proxies: your own reverse proxies (IPs or CIDRs). When the hop is
    | one of these, the visitor is the X-Forwarded-For entry it appended.
    |
    */

    'client_ip' => [
        'trust_vapor_source_ip' => env('LIVEWIRE_SECURITY_TRUST_VAPOR_SOURCE_IP'),
        'cloudflare' => (bool) env('LIVEWIRE_SECURITY_CLOUDFLARE', true),
        'edge_proxies' => array_values(array_filter(array_map(
            'trim',
            explode(',', (string) env('LIVEWIRE_SECURITY_EDGE_PROXIES', ''))
        ))),
    ],

    /*
    |--------------------------------------------------------------------------
    | Rule: exploit payloads
    |--------------------------------------------------------------------------
    |
    | Scans the raw body of POST/PUT/PATCH requests (not multipart uploads) for
    | PHP object-injection payloads: a serialized object header such as
    | O:38:"Illuminate\Broadcasting\BroadcastEvent", the gadget classes used in
    | public Laravel RCE chains, and the out-of-band callback hosts scanners
    | use to confirm blind RCE. None of these appear in a real Livewire request.
    |
    | mode: ban | log | off. Add your own signatures to extra_tokens.
    |
    */

    'payloads' => [
        'mode' => env('LIVEWIRE_SECURITY_PAYLOADS', 'ban'),
        'max_scan_bytes' => 512_000,
        'tokens' => [
            // Gadget classes from public Laravel / Livewire POP chains
            'SerializableClosure',
            'PendingBroadcast',
            'BroadcastEvent',
            'FnStream',
            'ShardedPrefixPublicUrlGenerator',
            '\\Prompts\\Terminal',

            // Out-of-band callback hosts used to confirm blind RCE
            'oast.online',
            'oast.fun',
            'oast.live',
            'oast.pro',
            'oast.site',
            'oast.me',
            'oastify.com',
            'interact.sh',
            'burpcollaborator.net',
            'dnslog.cn',
        ],
        'extra_tokens' => [],
    ],

    /*
    |--------------------------------------------------------------------------
    | Rule: Livewire tamper exceptions
    |--------------------------------------------------------------------------
    |
    | Livewire throws these when a request was edited by hand: a forged
    | checksum, a write to a #[Locked] property, a call to a method or a
    | property the component doesn't have. A real browser doesn't send those,
    | so the client is banned once it reaches `threshold` within `within`
    | seconds.
    |
    | mode: ban | log | off.
    | message: optional regex the exception message must match.
    |
    | Thresholds above 1 leave room for a visitor with a stale tab open across
    | a deploy that renamed a property, or across an APP_KEY change.
    |
    */

    'exceptions' => [
        CorruptComponentPayloadException::class => [
            'mode' => 'ban',
            'threshold' => 3,
            'within' => 3600,
            'reason' => 'forged Livewire checksum',
        ],

        CannotUpdateLockedPropertyException::class => [
            'mode' => 'ban',
            'threshold' => 1,
            'within' => 3600,
            'reason' => 'write to a #[Locked] Livewire property',
        ],

        MethodNotFoundException::class => [
            'mode' => 'ban',
            'threshold' => 3,
            'within' => 3600,
            'reason' => 'call to a Livewire method that does not exist',
        ],

        NonPublicComponentMethodCall::class => [
            'mode' => 'ban',
            'threshold' => 3,
            'within' => 3600,
            'reason' => 'call to a non-public Livewire method',
        ],

        PublicPropertyNotFoundException::class => [
            'mode' => 'ban',
            'threshold' => 2,
            'within' => 3600,
            // An EMPTY name ("[$]") is a root-level state sync some clients
            // send; only a NAMED unknown property is fuzzing.
            'message' => '/Public property \[\$[^\]]+\]/',
            'reason' => 'write to a Livewire property that does not exist',
        ],

        // A component that calls $this->validate() without rules throws this
        // for every visitor, so it is a bug signal before it is an attack one.
        MissingRulesException::class => [
            'mode' => 'log',
            'threshold' => 1,
            'within' => 3600,
            'reason' => 'Livewire method call that reached validate() without rules',
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Reporting
    |--------------------------------------------------------------------------
    |
    | Every ban (and every would-be ban in log mode, once per IP and rule per
    | hour) is written to log_channel (null = default). With report on, a
    | MakeDev\LivewireSecurity\IpBanned exception is also sent to your error
    | tracker (Flare, Sentry, Nightwatch, ...).
    |
    */

    'log_channel' => env('LIVEWIRE_SECURITY_LOG_CHANNEL'),

    'report' => (bool) env('LIVEWIRE_SECURITY_REPORT', true),

];
