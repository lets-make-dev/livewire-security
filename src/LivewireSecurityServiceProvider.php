<?php

namespace MakeDev\LivewireSecurity;

use Illuminate\Contracts\Http\Kernel as HttpKernel;
use Illuminate\Routing\Router;
use Illuminate\Support\ServiceProvider;
use MakeDev\LivewireSecurity\Console\BanCommand;
use MakeDev\LivewireSecurity\Console\StatusCommand;
use MakeDev\LivewireSecurity\Console\UnbanCommand;
use MakeDev\LivewireSecurity\Http\Middleware\BanExploitPayloads;
use MakeDev\LivewireSecurity\Http\Middleware\BanLivewireTampering;
use MakeDev\LivewireSecurity\Http\Middleware\BlockBannedIps;

class LivewireSecurityServiceProvider extends ServiceProvider
{
    /**
     * In the order they run: refuse banned IPs first, then scan the body,
     * then watch what the request made Livewire throw.
     *
     * @var array<string, class-string>
     */
    public const MIDDLEWARE = [
        'livewire-security.block' => BlockBannedIps::class,
        'livewire-security.payloads' => BanExploitPayloads::class,
        'livewire-security.tampering' => BanLivewireTampering::class,
    ];

    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../config/livewire-security.php', 'livewire-security');

        $this->app->singleton(BanManager::class);
        $this->app->singleton(ExceptionMonitor::class);
    }

    public function boot(): void
    {
        if ($this->app->runningInConsole()) {
            $this->publishes([
                __DIR__.'/../config/livewire-security.php' => config_path('livewire-security.php'),
            ], 'livewire-security-config');

            $this->commands([BanCommand::class, UnbanCommand::class, StatusCommand::class]);
        }

        $this->registerMiddleware();
    }

    protected function registerMiddleware(): void
    {
        $router = $this->app->make(Router::class);

        foreach (self::MIDDLEWARE as $alias => $middleware) {
            $router->aliasMiddleware($alias, $middleware);
        }

        $groups = (array) config('livewire-security.middleware_groups', ['web']);

        if ($groups === []) {
            return;
        }

        $kernel = $this->app->bound(HttpKernel::class) ? $this->app->make(HttpKernel::class) : null;

        if ($kernel !== null && method_exists($kernel, 'getMiddlewareGroups') && method_exists($kernel, 'setMiddlewareGroups')) {
            $all = $kernel->getMiddlewareGroups();

            foreach ($groups as $group) {
                $all[$group] = self::insertIntoGroup($all[$group] ?? []);
            }

            $kernel->setMiddlewareGroups($all);

            return;
        }

        foreach ($groups as $group) {
            foreach (self::MIDDLEWARE as $middleware) {
                $router->pushMiddlewareToGroup($group, $middleware);
            }
        }
    }

    /**
     * Place our middleware right after StartSession: late enough that the
     * session (and so a signed-in user's exemption) exists, early enough to
     * run before CSRF and the app's own web middleware, which would otherwise
     * reject a probe (419/401) before it could be banned. Without
     * StartSession in the group, they go first.
     *
     * @param  array<int, string>  $group
     * @return array<int, string>
     */
    public static function insertIntoGroup(array $group): array
    {
        $ours = array_values(self::MIDDLEWARE);
        $group = array_values(array_filter($group, fn ($middleware) => ! in_array($middleware, $ours, true)));

        $at = 0;

        foreach ($group as $index => $middleware) {
            if (is_string($middleware) && is_a($middleware, \Illuminate\Session\Middleware\StartSession::class, true)) {
                $at = $index + 1;
            }
        }

        array_splice($group, $at, 0, $ours);

        return $group;
    }
}
