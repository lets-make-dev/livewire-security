<?php

namespace MakeDev\LivewireSecurity\Tests;

use Illuminate\Support\Facades\Route;
use MakeDev\LivewireSecurity\LivewireSecurityServiceProvider;
use Orchestra\Testbench\TestCase as Orchestra;

abstract class TestCase extends Orchestra
{
    /** A routable public address that no rule exempts. */
    protected const ATTACKER = '203.0.113.50';

    protected function getPackageProviders($app): array
    {
        return [LivewireSecurityServiceProvider::class];
    }

    protected function defineEnvironment($app): void
    {
        $app['config']->set('cache.default', 'array');
        $app['config']->set('app.key', 'base64:'.base64_encode(str_repeat('k', 32)));
        $app['config']->set('livewire-security.report', false);
        $app['config']->set('livewire-security.client_ip.trust_vapor_source_ip', false);
    }

    protected function defineRoutes($router): void
    {
        Route::middleware('web')->group(function () {
            Route::get('/page', fn () => 'ok');
            Route::post('/livewire/update', fn () => 'ok');
            Route::get('/boom/{class}', function (string $class) {
                throw new $class(...$this->exceptionArgs($class));
            });
        });
    }

    /**
     * Constructor arguments for the Livewire exceptions the tests report.
     *
     * @return array<int, mixed>
     */
    protected function exceptionArgs(string $class): array
    {
        return match (class_basename($class)) {
            'MethodNotFoundException', 'NonPublicComponentMethodCall', 'CannotUpdateLockedPropertyException' => ['secret'],
            'PublicPropertyNotFoundException' => [$this->propertyName ?? 'secret', 'contact-form'],
            'MissingRulesException' => [new \stdClass],
            default => [],
        };
    }

    protected ?string $propertyName = null;

    /**
     * @param  array<string, string>  $server
     */
    protected function fromIp(string $ip, array $server = []): static
    {
        $this->serverVariables = array_merge(['REMOTE_ADDR' => $ip], $server);

        return $this;
    }
}
