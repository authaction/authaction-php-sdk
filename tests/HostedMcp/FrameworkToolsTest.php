<?php

declare(strict_types=1);

namespace AuthAction\Tests\HostedMcp;

use AuthAction\HostedMcp\AttributeTools;
use AuthAction\HostedMcp\HostedMcpTool;
use AuthAction\HostedMcp\LaravelTools;
use AuthAction\HostedMcp\McpManifest;
use AuthAction\HostedMcp\McpManifestException;
use Illuminate\Container\Container;
use Illuminate\Events\Dispatcher;
use Illuminate\Routing\Router;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Routing\Attribute\Route;

final class OrderController
{
    #[HostedMcpTool(description: 'Get one order', hideResponseFields: ['card'])]
    public function show(string $id): string { return $id; }

    #[HostedMcpTool(name: 'createOrder', readOnly: false, input: ['type' => 'object', 'properties' => ['item' => ['type' => 'string'], 'dry' => ['type' => 'boolean']]], in: ['dry' => 'query'])]
    public function store(): string { return ''; }

    public function health(): string { return ''; }
}

#[Route('/v1/items')]
final class ItemController
{
    #[Route('/{id}', methods: ['GET'])]
    #[HostedMcpTool(description: 'Get one item')]
    public function getItem(string $id): string { return $id; }

    #[Route('/{id<\d+>}', name: 'x', requirements: [], options: [], defaults: [], host: null, methods: ['DELETE'])]
    #[HostedMcpTool(name: 'deleteItem')]
    public function delete(string $id): string { return $id; }
}

final class PlainController
{
    #[HostedMcpTool(name: 'ping', method: 'GET', path: '/ping')]
    public function ping(): string { return ''; }
}

final class FrameworkToolsTest extends TestCase
{
    private function router(): Router
    {
        if (!class_exists(Router::class)) {
            $this->markTestSkipped('illuminate/routing is not installed (CI installs it on PHP 8.2 and later)');
        }
        return new Router(new Dispatcher(), new Container());
    }

    public function testLaravelControllersAndClosures(): void
    {
        $r = $this->router();
        $r->prefix('v1')->group(function (Router $r) {
            $r->get('orders/{id}', [OrderController::class, 'show']);
            $r->post('orders', [OrderController::class, 'store']);
            $r->get('health', [OrderController::class, 'health']);
            $r->delete('orders/{id}', #[HostedMcpTool(name: 'deleteOrder')] fn (string $id) => '');
        });
        $m = McpManifest::build(LaravelTools::collect($r), 'b');
        $got = array_map(fn ($t) => "{$t['method']} {$t['path']} {$t['name']}", $m['tools']);
        $this->assertSame(['POST /v1/orders createOrder', 'DELETE /v1/orders/{id} deleteOrder', 'GET /v1/orders/{id} show'], $got);
        $this->assertSame('Get one order', $m['tools'][2]['description']);
        $this->assertSame(['card'], $m['tools'][2]['hideResponseFields']);
        $this->assertSame(['dry' => 'query'], $m['tools'][0]['in']);
        $this->assertFalse($m['tools'][0]['readOnly']);
    }

    public function testLaravelRefusals(): void
    {
        $optional = $this->router();
        $optional->get('orders/{id?}', [OrderController::class, 'show']);
        $this->assertRefused(fn () => LaravelTools::collect($optional), 'optional');

        $closure = $this->router();
        $closure->get('x', #[HostedMcpTool] fn () => '');
        $this->assertRefused(fn () => LaravelTools::collect($closure), 'closure');

        $several = $this->router();
        $several->match(['GET', 'POST'], 'x', [OrderController::class, 'show']);
        $this->assertRefused(fn () => LaravelTools::collect($several), 'pass method');
    }

    public function testSymfonyRoutesAndPlainAttributes(): void
    {
        $this->assertRefused(fn () => AttributeTools::collect([ItemController::class]), 'pattern');

        $tools = AttributeTools::collect([PlainController::class]);
        $this->assertSame([['name' => 'ping', 'method' => 'GET', 'path' => '/ping']], $tools);
    }

    public function testSymfonyPrefixAndMethods(): void
    {
        $tools = AttributeTools::collect([SymfonyOnlyGood::class]);
        $this->assertSame([['name' => 'getItem', 'method' => 'GET', 'path' => '/v1/items/{id}', 'description' => 'Get one item']], $tools);
    }

    private function assertRefused(callable $fn, string $why): void
    {
        try {
            $fn();
            $this->fail('expected a refusal');
        } catch (McpManifestException $e) {
            $this->assertStringContainsString($why, $e->getMessage());
        }
    }
}

#[Route('/v1/items')]
final class SymfonyOnlyGood
{
    #[Route('/{id}', methods: ['GET'])]
    #[HostedMcpTool(description: 'Get one item')]
    public function getItem(string $id): string { return $id; }
}
