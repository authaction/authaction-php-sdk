<?php

declare(strict_types=1);

namespace AuthAction\HostedMcp;

use Closure;
use ReflectionFunction;
use ReflectionFunctionAbstract;
use ReflectionMethod;

/**
 * Collects #[HostedMcpTool] routes from a Laravel router: controller methods
 * and closures. Method and path come from the route.
 */
final class LaravelTools
{
    /**
     * @param \Illuminate\Routing\Router $router
     * @return array<int, array<string, mixed>> Tool definitions, ordered by path then method.
     */
    public static function collect(object $router): array
    {
        $tools = [];
        foreach ($router->getRoutes()->getRoutes() as $route) {
            $handler = self::handler($route->getAction('uses'));
            if ($handler === null) {
                continue;
            }
            $attrs = $handler->getAttributes(HostedMcpTool::class);
            if (!$attrs) {
                continue;
            }
            /** @var HostedMcpTool $attr */
            $attr = $attrs[0]->newInstance();
            $where = $route->getActionName() . ' (' . $route->uri() . ')';
            $uri = '/' . ltrim($route->uri(), '/');
            if (preg_match('~\{[^}]*\?\}~', $uri)) {
                throw new McpManifestException("{$where} has an optional parameter. Declare one route per path instead");
            }

            $methods = array_values(array_diff($route->methods(), ['HEAD', 'OPTIONS']));
            $method = $attr->method;
            if ($method === null) {
                if (count($methods) !== 1) {
                    throw new McpManifestException("{$where} serves " . implode(', ', $methods) . '; pass method: to #[HostedMcpTool] to pick one');
                }
                $method = $methods[0];
            }
            $default = $handler instanceof ReflectionMethod ? $handler->getName() : null;
            if ($attr->name === null && $default === null) {
                throw new McpManifestException("{$where} is a closure; give #[HostedMcpTool] a name");
            }
            $tools[] = $attr->definition((string) ($attr->name ?? $default), $method, $uri);
        }
        usort($tools, static fn (array $a, array $b) => [$a['path'], strtoupper((string) $a['method'])] <=> [$b['path'], strtoupper((string) $b['method'])]);
        return $tools;
    }

    private static function handler(mixed $uses): ?ReflectionFunctionAbstract
    {
        if ($uses instanceof Closure) {
            return new ReflectionFunction($uses);
        }
        if (is_string($uses)) {
            [$class, $method] = str_contains($uses, '@') ? explode('@', $uses, 2) : [$uses, '__invoke'];
            if (class_exists($class) && method_exists($class, $method)) {
                return new ReflectionMethod($class, $method);
            }
        }
        return null;
    }
}
