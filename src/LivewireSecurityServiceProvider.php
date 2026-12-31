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

        // Through the kernel when we can, so a later kernel sync keeps them;
        // the router alone otherwise.
        $kernel = $this->app->bound(HttpKernel::class) ? $this->app->make(HttpKernel::class) : null;

        foreach ($groups as $group) {
            foreach (self::MIDDLEWARE as $middleware) {
                if ($kernel !== null && method_exists($kernel, 'appendMiddlewareToGroup') && array_key_exists($group, $kernel->getMiddlewareGroups())) {
                    $kernel->appendMiddlewareToGroup($group, $middleware);
                } else {
                    $router->pushMiddlewareToGroup($group, $middleware);
                }
            }
        }
    }
}
