# make-dev/livewire-security

Ban the IPs that probe your Livewire app.

- **Exploit payloads.** Requests whose body carries a PHP object-injection payload (a serialized object such as `O:38:"Illuminate\Broadcasting\BroadcastEvent"`, a gadget class from a public Laravel RCE chain, or an out-of-band callback host like `*.oast.fun`) ban the sender on the first one.
- **Livewire tampering.** Exceptions a real browser never causes (a forged checksum, a write to a `#[Locked]` property, a call to a method or property the component doesn't have) ban the sender once they reach a threshold.
- **Enforcement everywhere.** Banned IPs are refused on every `web` route, including `/livewire/update`, Livewire uploads and previews.
- **The real client IP.** Bans are keyed on the actual visitor behind Vapor, Cloudflare or your own proxies, never on the spoofable left end of `X-Forwarded-For`. Private, loopback and shared-edge addresses are never banned.
- **No vulnerable Livewire.** The package requires `livewire/livewire ^3.6.4 || ^4.4.14`, so Composer refuses to install it next to a Livewire release with a known RCE (CVE-2025-54068, and the 4.3.2–4.4.13 `WithPagination` RCE).

Laravel 11, 12, 13 · PHP 8.2+ · Livewire 3 and 4 · Filament 3, 4, 5.

## Install

```bash
composer require make-dev/livewire-security
```

That's it. The middleware goes into the `web` group automatically, right after `StartSession`, so it runs before CSRF and your own web middleware (a probe rejected with a 419 first would never be banned) while signed-in users can still be exempted. To see what it would ban before it bans anything, start in dry-run mode:

```dotenv
LIVEWIRE_SECURITY_DRY_RUN=true
```

Publish the config to change rules or thresholds:

```bash
php artisan vendor:publish --tag=livewire-security-config
```

Use a cache store shared by every server or Lambda (redis, database, dynamodb). A per-server `array` or `file` store means a ban only applies where it was set:

```dotenv
LIVEWIRE_SECURITY_CACHE_STORE=redis
```

## Rules

Every rule has a mode: `ban`, `log` (report the would-be ban, let the request through) or `off`.

| Rule | Default |
|---|---|
| Exploit payload in a POST/PUT/PATCH body (multipart uploads are skipped) | ban on the 1st |
| `CorruptComponentPayloadException`: forged checksum | ban on the 3rd within an hour |
| `CannotUpdateLockedPropertyException`: write to a `#[Locked]` property | ban on the 1st |
| `MethodNotFoundException`: call to a method that doesn't exist | ban on the 3rd within an hour |
| `NonPublicComponentMethodCall`: call to a protected or private method | ban on the 3rd within an hour |
| `PublicPropertyNotFoundException`: write to a property that doesn't exist (named only; the empty `[$]` root sync some clients send is ignored) | ban on the 2nd within an hour |
| `MissingRulesException`: a method call that reached `validate()` without rules | log only (usually a bug, not an attack) |

Thresholds above 1 leave room for a visitor whose tab stayed open across a deploy that renamed a property, or across an `APP_KEY` change.

Add your own payload signatures with `payloads.extra_tokens`, or any exception class (yours included) to `exceptions`:

```php
'exceptions' => [
    \App\Exceptions\ForgedSignature::class => [
        'mode' => 'ban',
        'threshold' => 1,
        'within' => 3600,
        'reason' => 'forged signature event',
    ],
],
```

Exceptions are read off the response that Laravel's router renders, not from a `reportable()` callback. Livewire 4 gives several of these exceptions a `report()` method that returns `true` in production, which makes Laravel skip every `reportable()` callback.

## Who is never banned

- Private, loopback and reserved addresses, and Cloudflare's edge ranges.
- Your own proxies (`LIVEWIRE_SECURITY_EDGE_PROXIES`) and anything in `LIVEWIRE_SECURITY_NEVER_BAN` (IPs or CIDRs, comma-separated).
- Signed-in users on the `exempt_guards` (default `web`). They are also never blocked, so a stale ban can't lock an admin out.

## Client IP

| Setup | What to set |
|---|---|
| Laravel Vapor | nothing: `X-Vapor-Source-Ip` (filled from API Gateway, unforgeable) is used automatically |
| Behind Cloudflare | nothing: `CF-Connecting-IP` is used, but only when the connecting hop is a verified Cloudflare edge |
| Behind your own reverse proxy | `LIVEWIRE_SECURITY_EDGE_PROXIES=10.0.0.5,192.0.2.0/24` |
| Anything else | make sure `TrustProxies` trusts only your real proxies |

## Commands

```bash
php artisan livewire-security:status              # rule modes, cache store, groups
php artisan livewire-security:status 203.0.113.9  # is it banned, and why
php artisan livewire-security:ban 203.0.113.9 --days=7 --reason="scanner"
php artisan livewire-security:unban 203.0.113.9
```

## Reporting

Every ban, and every would-be ban in log mode (once per IP and rule per hour), is written to `LIVEWIRE_SECURITY_LOG_CHANNEL` (default channel when unset). With `LIVEWIRE_SECURITY_REPORT=true` (the default), a `MakeDev\LivewireSecurity\IpBanned` exception also goes to your error tracker, with the rule, reason, IP, method, host, path and user agent.

## Registering the middleware yourself

Set `middleware_groups` to `[]` and add them in this order, ideally right after `StartSession`:

```php
->withMiddleware(function (Middleware $middleware) {
    $middleware->web(append: [
        \MakeDev\LivewireSecurity\Http\Middleware\BlockBannedIps::class,
        \MakeDev\LivewireSecurity\Http\Middleware\BanExploitPayloads::class,
        \MakeDev\LivewireSecurity\Http\Middleware\BanLivewireTampering::class,
    ]);
})
```

## Sharing bans with existing middleware

If your app already bans IPs under its own cache key, point the package at it so both read and write the same bans:

```php
'ban' => ['key' => 'banned_ip:{ip}', /* ... */],
```

## License

MIT
