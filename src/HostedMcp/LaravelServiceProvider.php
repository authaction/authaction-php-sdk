<?php

declare(strict_types=1);

namespace AuthAction\HostedMcp;

use Illuminate\Support\ServiceProvider;

/** Registers `php artisan authaction:mcp-export` (discovered automatically). */
final class LaravelServiceProvider extends ServiceProvider
{
    public function boot(): void
    {
        if ($this->app->runningInConsole()) {
            $this->commands([LaravelExportCommand::class]);
        }
    }
}
