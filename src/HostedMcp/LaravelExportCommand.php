<?php

declare(strict_types=1);

namespace AuthAction\HostedMcp;

use Illuminate\Console\Command;
use Illuminate\Routing\Router;

/**
 * `php artisan authaction:mcp-export mcp-manifest.json`: writes the hosted MCP
 * manifest for this app's #[HostedMcpTool] routes.
 */
final class LaravelExportCommand extends Command
{
    protected $signature = 'authaction:mcp-export {file=mcp-manifest.json} {--build= : Build id recorded in the manifest}';

    protected $description = 'Write the AuthAction hosted MCP manifest for #[HostedMcpTool] routes';

    public function handle(Router $router): int
    {
        try {
            $count = McpManifest::writeTo((string) $this->argument('file'), LaravelTools::collect($router), $this->option('build') ?: null);
        } catch (McpManifestException $e) {
            $this->error('authaction-mcp: ' . $e->getMessage());
            return 1;
        }
        $this->info("authaction-mcp: wrote {$count} tools to " . $this->argument('file'));
        return 0;
    }
}
