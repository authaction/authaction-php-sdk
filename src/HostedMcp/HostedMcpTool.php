<?php

declare(strict_types=1);

namespace AuthAction\HostedMcp;

use Attribute;

/**
 * Makes an endpoint a tool on your AuthAction hosted MCP server. Method and
 * path come from the route (Laravel, or Symfony #[Route]); for anything
 * else, give them here.
 *
 *     #[HostedMcpTool(description: 'Get one order', hideResponseFields: ['card'])]
 *     public function show(string $id) { ... }
 */
#[Attribute(Attribute::TARGET_METHOD | Attribute::TARGET_FUNCTION)]
final class HostedMcpTool
{
    /**
     * @param string|null                 $name               Tool name. Defaults to the method name.
     * @param string|null                 $description        What the tool does, shown to the agent.
     * @param bool|null                   $readOnly           Whether the call only reads. By default true for GET and HEAD.
     * @param bool|null                   $enabled            false keeps the endpoint off the hosted server.
     * @param string[]|null               $hideResponseFields Response fields removed before the agent sees the result.
     * @param array<string, mixed>|null   $input              JSON Schema (type "object") for the tool input. Defaults to the path parameters.
     * @param array<string, string>|null  $in                 Where each non-path input goes: 'query' or 'body'.
     * @param string|null                 $method             The HTTP method, when the route serves several or none is known.
     * @param string|null                 $path               The path, when no route is known.
     */
    public function __construct(
        public readonly ?string $name = null,
        public readonly ?string $description = null,
        public readonly ?bool $readOnly = null,
        public readonly ?bool $enabled = null,
        public readonly ?array $hideResponseFields = null,
        public readonly ?array $input = null,
        public readonly ?array $in = null,
        public readonly ?string $method = null,
        public readonly ?string $path = null,
    ) {}

    /**
     * The tool definition (manifest keys) for this endpoint.
     *
     * @return array<string, mixed>
     */
    public function definition(string $defaultName, ?string $method, ?string $path): array
    {
        $def = [
            'name' => $this->name ?? $defaultName,
            'method' => $this->method ?? $method,
            'path' => $this->path ?? $path,
        ];
        foreach (['description', 'readOnly', 'enabled', 'hideResponseFields', 'input', 'in'] as $key) {
            if ($this->{$key} !== null) {
                $def[$key] = $this->{$key};
            }
        }
        return $def;
    }
}
