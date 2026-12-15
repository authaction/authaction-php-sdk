<?php

declare(strict_types=1);

namespace AuthAction\Tests\HostedMcp;

use AuthAction\HostedMcp\McpManifest;
use AuthAction\HostedMcp\McpManifestException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** The shared hosted MCP manifest cases: every AuthAction SDK must agree. */
final class McpManifestTest extends TestCase
{
    private static function cases(): array
    {
        return json_decode((string) file_get_contents(__DIR__ . '/hosted-mcp-manifest-cases.json'), true, flags: JSON_THROW_ON_ERROR);
    }

    /** Compare as the server sees it: through the JSON writer. */
    private static function viaJson(array $manifest): array
    {
        return json_decode(McpManifest::toJson($manifest), true, flags: JSON_THROW_ON_ERROR);
    }

    public static function toolCases(): iterable
    {
        foreach (self::cases()['tools'] as $c) {
            yield $c['name'] => [$c];
        }
    }

    public static function manifestCases(): iterable
    {
        foreach (self::cases()['manifests'] as $c) {
            yield $c['name'] => [$c];
        }
    }

    #[DataProvider('toolCases')]
    public function testSharedToolCase(array $c): void
    {
        if (isset($c['error'])) {
            $this->expectException(McpManifestException::class);
            $this->expectExceptionMessage($c['error']);
            McpManifest::build([$c['definition']], 'b1');
            return;
        }
        // assertEquals on arrays ignores key order, as JSON objects do.
        $this->assertEquals($c['expected'], self::viaJson(McpManifest::build([$c['definition']], 'b1'))['tools'][0]);
    }

    #[DataProvider('manifestCases')]
    public function testSharedManifestCase(array $c): void
    {
        if (isset($c['error'])) {
            $this->expectException(McpManifestException::class);
            $this->expectExceptionMessage($c['error']);
            McpManifest::build($c['definitions']);
            return;
        }
        $m = self::viaJson(McpManifest::build($c['definitions'], $c['build']));
        $this->assertSame(1, $m['version']);
        $this->assertSame($c['expected']['source']['build'], $m['source']['build']);
        $this->assertSame('authaction/authaction-php-sdk', $m['source']['sdk']);
        $this->assertEquals($c['expected']['tools'], $m['tools']);
    }

    public function testEmptySchemaMapsAreWrittenAsObjects(): void
    {
        $json = McpManifest::toJson(McpManifest::build([
            ['name' => 'a', 'method' => 'GET', 'path' => '/a'],
            ['name' => 'b', 'method' => 'POST', 'path' => '/b', 'input' => ['type' => 'object', 'properties' => ['x' => []], 'required' => []]],
        ], 'b'));
        $this->assertStringContainsString('"properties": {}', $json);
        $this->assertStringContainsString('"x": {}', $json);
        $this->assertStringContainsString('"required": []', $json);
        $this->assertStringStartsWith("{\n    \"version\": 1", $json);
    }
}
