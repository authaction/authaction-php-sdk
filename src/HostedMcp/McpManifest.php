<?php

declare(strict_types=1);

namespace AuthAction\HostedMcp;

/**
 * Builds and validates the manifest a hosted MCP server is synced from,
 * pushed with `npx @authaction/cli hosted-mcp sync <slug> --manifest <file>`.
 * The rules match the other AuthAction SDKs exactly.
 */
final class McpManifest
{
    public const SDK_NAME = 'authaction/authaction-php-sdk';
    public const SDK_VERSION = '0.2.0';
    public const MAX_TOOLS = 200;
    public const EXPORT_ENV = 'AUTHACTION_MCP_EXPORT';

    private const MAX_DESCRIPTION = 1024;
    private const MAX_INPUT_PROPERTIES = 100;
    private const MAX_HIDDEN_FIELDS = 50;
    private const PROPERTY_SOURCE = '^[a-zA-Z_][a-zA-Z0-9_.-]{0,63}$';
    private const METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD'];
    private const NO_BODY = ['GET', 'HEAD', 'DELETE'];
    private const PATH_RE = '~^/(?:[A-Za-z0-9\-._\~!$&\'()*+,;=:@/]|%[0-9A-Fa-f]{2}|\{[a-zA-Z_][a-zA-Z0-9_.-]{0,63}\})*$~';

    /** Turns `{id}`, `:id` and `[id]` parameters into `{id}`. */
    public static function toMcpPath(mixed $path, ?string $tool = null): string
    {
        if (!is_string($path) || $path === '') {
            throw new McpManifestException('path must be a non-empty string', $tool);
        }
        if (preg_match('~\[\[?\.\.\.~', $path)) {
            throw new McpManifestException("path \"{$path}\" has a catch-all segment, which cannot be a tool. Add a route for the specific path instead", $tool);
        }
        $out = preg_replace('~\[([^\]/]+)\]~', '{$1}', $path);
        $out = preg_replace_callback('~:([A-Za-z_][A-Za-z0-9_]*)(\?|\()?~', function (array $m) use ($path, $tool) {
            $suffix = $m[2] ?? '';
            if ($suffix === '?') {
                throw new McpManifestException("path \"{$path}\" has an optional parameter \":{$m[1]}?\". Declare one route per path instead", $tool);
            }
            if ($suffix === '(') {
                throw new McpManifestException("path \"{$path}\" has a pattern on \":{$m[1]}\". Use a plain parameter for tool paths", $tool);
            }
            return '{' . $m[1] . '}';
        }, $out);
        if (str_contains($out, '*')) {
            throw new McpManifestException("path \"{$path}\" has a wildcard, which cannot be a tool", $tool);
        }
        if (!str_starts_with($out, '/')) {
            $out = '/' . $out;
        }
        // A trailing slash is kept: some frameworks route on it.
        return $out;
    }

    /** @return string[] The `{param}` names in a path, in order. */
    public static function pathParams(string $path): array
    {
        preg_match_all('~\{([^{}]*)\}~', $path, $m);
        return $m[1];
    }

    /**
     * Validates one definition (manifest keys) and returns the manifest tool.
     *
     * @param array<string, mixed> $def
     * @return array<string, mixed>
     */
    public static function normalizeTool(array $def, int $index = 0): array
    {
        $name = $def['name'] ?? null;
        $tool = is_string($name) && $name !== '' ? $name : '#' . ($index + 1);
        if (!is_string($name) || $name === '') {
            throw new McpManifestException('name is required', $tool);
        }
        if (!preg_match('~^[a-zA-Z0-9_-]{1,64}$~', $name)) {
            throw new McpManifestException('name must be 1 to 64 letters, digits, "_" or "-"', $tool);
        }
        $rawMethod = $def['method'] ?? null;
        $method = is_string($rawMethod) ? strtoupper($rawMethod) : '';
        if (!in_array($method, self::METHODS, true)) {
            $shown = is_scalar($rawMethod) ? (string) $rawMethod : json_encode($rawMethod);
            throw new McpManifestException("method \"{$shown}\" is not supported; use one of " . implode(', ', self::METHODS), $tool);
        }
        $path = self::toMcpPath($def['path'] ?? null, $tool);
        self::validatePath($path, $tool);
        $params = self::pathParams($path);

        $out = ['name' => $name, 'method' => $method, 'path' => $path];
        if (array_key_exists('description', $def) && $def['description'] !== null) {
            if (!is_string($def['description'])) {
                throw new McpManifestException('description must be a string', $tool);
            }
            if (self::length($def['description']) > self::MAX_DESCRIPTION) {
                throw new McpManifestException('description is longer than ' . self::MAX_DESCRIPTION . ' characters', $tool);
            }
            $out['description'] = $def['description'];
        }
        $out['input'] = ($def['input'] ?? null) === null
            ? self::deriveInput($params)
            : self::validateInput($def['input'], $params, $tool);
        if (($def['in'] ?? null) !== null) {
            $out['in'] = self::validateIn($def['in'], $method, $out['input'], $params, $tool);
        }
        foreach (['readOnly', 'enabled'] as $key) {
            if (($def[$key] ?? null) !== null) {
                if (!is_bool($def[$key])) {
                    throw new McpManifestException("{$key} must be a boolean", $tool);
                }
                $out[$key] = $def[$key];
            }
        }
        if (($def['hideResponseFields'] ?? null) !== null) {
            $hidden = $def['hideResponseFields'];
            if (!is_array($hidden) || !array_is_list($hidden)) {
                throw new McpManifestException('hideResponseFields must be an array of field names', $tool);
            }
            foreach ($hidden as $f) {
                if (!is_string($f) || $f === '') {
                    throw new McpManifestException('hideResponseFields must be an array of field names', $tool);
                }
            }
            if (count($hidden) > self::MAX_HIDDEN_FIELDS) {
                throw new McpManifestException('hideResponseFields has ' . count($hidden) . ' entries; at most ' . self::MAX_HIDDEN_FIELDS . ' are allowed', $tool);
            }
            $out['hideResponseFields'] = $hidden;
        }
        return $out;
    }

    /**
     * Validates definitions and returns a version 1 manifest. A null build
     * falls back to AUTHACTION_BUILD_ID, VERCEL_GIT_COMMIT_SHA or GITHUB_SHA.
     *
     * @param array<int, array<string, mixed>> $definitions
     * @return array<string, mixed>
     */
    public static function build(array $definitions, ?string $build = null): array
    {
        if (count($definitions) > self::MAX_TOOLS) {
            throw new McpManifestException('manifest has ' . count($definitions) . ' tools; at most ' . self::MAX_TOOLS . ' are allowed');
        }
        $names = [];
        $tools = [];
        foreach (array_values($definitions) as $i => $def) {
            if (!is_array($def)) {
                throw new McpManifestException('tool #' . ($i + 1) . ' must be an object');
            }
            $t = self::normalizeTool($def, $i);
            if (isset($names[$t['name']])) {
                throw new McpManifestException('name is used by more than one tool', $t['name']);
            }
            $names[$t['name']] = true;
            $tools[] = $t;
        }
        if ($build === null || $build === '') {
            foreach (['AUTHACTION_BUILD_ID', 'VERCEL_GIT_COMMIT_SHA', 'GITHUB_SHA'] as $key) {
                $v = getenv($key);
                if (is_string($v) && $v !== '') {
                    $build = $v;
                    break;
                }
            }
        }
        $source = ['sdk' => self::SDK_NAME, 'sdkVersion' => self::SDK_VERSION];
        if ($build !== null && $build !== '') {
            $source['build'] = $build;
        }
        return ['version' => 1, 'source' => $source, 'tools' => $tools];
    }

    /** The manifest as JSON, with empty schema maps written as objects. */
    public static function toJson(array $manifest): string
    {
        $manifest['tools'] = array_map(static function (array $t) {
            $t['input'] = self::schema($t['input']);
            if (isset($t['in'])) {
                $t['in'] = (object) $t['in'];
            }
            return $t;
        }, $manifest['tools']);
        return json_encode($manifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n";
    }

    /**
     * Builds the manifest and writes it; returns the number of tools.
     *
     * @param array<int, array<string, mixed>> $definitions
     */
    public static function writeTo(string $file, array $definitions, ?string $build = null): int
    {
        $manifest = self::build($definitions, $build);
        file_put_contents($file, self::toJson($manifest));
        return count($manifest['tools']);
    }

    private static function validatePath(string $path, string $tool): void
    {
        if (!preg_match(self::PATH_RE, $path)) {
            throw new McpManifestException("path \"{$path}\" must start with \"/\" and use only URL path characters and {name} parameters", $tool);
        }
        foreach (explode('/', $path) as $segment) {
            if ($segment === '.' || $segment === '..') {
                throw new McpManifestException("path \"{$path}\" cannot contain \".\" or \"..\" segments", $tool);
            }
        }
        $seen = [];
        foreach (self::pathParams($path) as $p) {
            if (isset($seen[$p])) {
                throw new McpManifestException("path parameter {{$p}} appears more than once", $tool);
            }
            $seen[$p] = true;
        }
    }

    private static function deriveInput(array $params): array
    {
        $props = [];
        foreach ($params as $p) {
            $props[$p] = ['type' => 'string'];
        }
        $out = ['type' => 'object', 'properties' => $props];
        if ($params) {
            $out['required'] = $params;
        }
        return $out;
    }

    private static function isMap(mixed $v): bool
    {
        return is_array($v) && ($v === [] || !array_is_list($v));
    }

    private static function validateInput(mixed $input, array $params, string $tool): array
    {
        if (!is_array($input) || ($input['type'] ?? null) !== 'object') {
            throw new McpManifestException('input must be a JSON Schema with type "object"', $tool);
        }
        $props = $input['properties'] ?? [];
        if (!self::isMap($props)) {
            throw new McpManifestException('input.properties must be an object', $tool);
        }
        if (count($props) > self::MAX_INPUT_PROPERTIES) {
            throw new McpManifestException('input has ' . count($props) . ' properties; at most ' . self::MAX_INPUT_PROPERTIES . ' are allowed', $tool);
        }
        foreach (array_keys($props) as $n) {
            if (!preg_match('~' . self::PROPERTY_SOURCE . '~', (string) $n)) {
                throw new McpManifestException("input property \"{$n}\" must match " . self::PROPERTY_SOURCE, $tool);
            }
        }
        foreach ($params as $p) {
            if (!array_key_exists($p, $props)) {
                throw new McpManifestException("path parameter {{$p}} is missing from input.properties", $tool);
            }
        }
        if (array_key_exists('required', $input) && $input['required'] !== null) {
            $req = $input['required'];
            $ok = is_array($req) && array_is_list($req);
            foreach ($ok ? $req : [] as $r) {
                $ok = $ok && is_string($r);
            }
            if (!$ok) {
                throw new McpManifestException('input.required must be an array of property names', $tool);
            }
        }
        return $input;
    }

    private static function validateIn(mixed $in, string $method, array $schema, array $params, string $tool): array
    {
        if (!self::isMap($in)) {
            throw new McpManifestException('"in" must be an object', $tool);
        }
        $props = $schema['properties'] ?? [];
        $out = [];
        foreach ($in as $key => $loc) {
            if ($loc !== 'query' && $loc !== 'body') {
                throw new McpManifestException("\"in.{$key}\" must be \"query\" or \"body\"", $tool);
            }
            if (!array_key_exists($key, $props)) {
                throw new McpManifestException("\"in.{$key}\" is not an input property", $tool);
            }
            if (in_array($key, $params, true)) {
                throw new McpManifestException("\"in.{$key}\" is a path parameter and is always sent in the path", $tool);
            }
            if ($loc === 'body' && in_array($method, self::NO_BODY, true)) {
                throw new McpManifestException("{$method} cannot send \"{$key}\" in the body", $tool);
            }
            $out[$key] = $loc;
        }
        return $out;
    }

    /** UTF-16 length, as the other SDKs count it. */
    private static function length(string $s): int
    {
        return intdiv(strlen((string) mb_convert_encoding($s, 'UTF-16LE', 'UTF-8')), 2);
    }

    /** A JSON Schema with its maps as objects, so an empty one is written `{}`. */
    private static function schema(mixed $v): mixed
    {
        if (!is_array($v)) {
            return $v;
        }
        if ($v === []) {
            return new \stdClass();
        }
        if (array_is_list($v)) {
            return array_map([self::class, 'schema'], $v);
        }
        $out = [];
        foreach ($v as $k => $x) {
            if (in_array($k, ['properties', 'patternProperties', '$defs', 'definitions'], true) && is_array($x)) {
                $out[$k] = (object) array_map([self::class, 'schema'], $x);
            } elseif (in_array($k, ['items', 'additionalProperties', 'not', 'if', 'then', 'else'], true)) {
                $out[$k] = self::schema($x);
            } elseif (in_array($k, ['anyOf', 'oneOf', 'allOf'], true) && is_array($x)) {
                $out[$k] = array_map([self::class, 'schema'], $x);
            } else {
                $out[$k] = $x;
            }
        }
        return (object) $out;
    }
}
