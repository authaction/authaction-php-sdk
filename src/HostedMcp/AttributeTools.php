<?php

declare(strict_types=1);

namespace AuthAction\HostedMcp;

use ReflectionClass;
use ReflectionMethod;

/**
 * Collects #[HostedMcpTool] methods from classes: method and path come from
 * Symfony's #[Route] (read by reflection, so Symfony is not required), or
 * from the tool attribute itself for any other framework.
 */
final class AttributeTools
{
    private const ROUTE_ATTRIBUTES = [
        'Symfony\\Component\\Routing\\Attribute\\Route',
        'Symfony\\Component\\Routing\\Annotation\\Route',
    ];

    /**
     * @param class-string[] $classes
     * @return array<int, array<string, mixed>> Tool definitions.
     */
    public static function collect(array $classes): array
    {
        $tools = [];
        foreach ($classes as $class) {
            $ref = new ReflectionClass($class);
            [$prefix] = self::route($ref->getAttributes());
            foreach ($ref->getMethods(ReflectionMethod::IS_PUBLIC) as $m) {
                $attrs = $m->getAttributes(HostedMcpTool::class);
                if (!$attrs) {
                    continue;
                }
                /** @var HostedMcpTool $attr */
                $attr = $attrs[0]->newInstance();
                $where = $ref->getShortName() . '::' . $m->getName();
                [$path, $methods] = self::route($m->getAttributes());
                $path = $path === null ? null : self::join($prefix ?? '', $path);
                if ($path !== null && preg_match('~\{[^}]*(<|\?)[^}]*\}~', $path)) {
                    throw new McpManifestException("{$where}: path \"{$path}\" has a pattern or optional parameter. Use a plain parameter for tool paths");
                }
                $method = $attr->method;
                if ($method === null) {
                    if (count($methods) !== 1) {
                        throw new McpManifestException("{$where} serves " . ($methods ? implode(', ', $methods) : 'every method') . '; pass method: to #[HostedMcpTool] to pick one');
                    }
                    $method = $methods[0];
                }
                if ($attr->path === null && $path === null) {
                    throw new McpManifestException("{$where} has no #[Route]; pass path: to #[HostedMcpTool]");
                }
                $tools[] = $attr->definition($m->getName(), $method, $path);
            }
        }
        return $tools;
    }

    /**
     * @param \ReflectionAttribute[] $attributes
     * @return array{0: ?string, 1: string[]}
     */
    private static function route(array $attributes): array
    {
        foreach ($attributes as $a) {
            if (in_array($a->getName(), self::ROUTE_ATTRIBUTES, true)) {
                $args = $a->getArguments();
                $path = $args['path'] ?? $args[0] ?? null;
                $methods = (array) ($args['methods'] ?? $args[6] ?? []);
                return [is_string($path) ? $path : null, array_map('strtoupper', $methods)];
            }
        }
        return [null, []];
    }

    private static function join(string $a, string $b): string
    {
        return rtrim($a, '/') . '/' . ltrim($b, '/');
    }
}
