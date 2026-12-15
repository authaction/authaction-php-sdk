# authaction-php-sdk

AuthAction JWT verification SDK for PHP 8.1+. Works with **Laravel**, **PSR-15** frameworks (Slim, Mezzio), and plain PHP.

## Installation

```bash
composer require authaction/authaction-php-sdk
```

## Quick start

```php
use AuthAction\AuthAction;

$aa = new AuthAction(
    domain:   $_ENV['AUTHACTION_DOMAIN'],
    audience: $_ENV['AUTHACTION_AUDIENCE'],
);

// Verify a raw token — throws TokenExpiredException / TokenInvalidException on failure
$payload = $aa->verifyToken($token);
echo $payload->sub;

// Verify from Authorization header — returns null on missing/invalid
$payload = $aa->verifyRequest($_SERVER['HTTP_AUTHORIZATION'] ?? null);
```

## Laravel

```php
// bootstrap/app.php
->withMiddleware(function (Middleware $middleware) {
    $middleware->alias(['auth.jwt' => \AuthAction\Middleware\LaravelMiddleware::class]);
})

// routes/api.php
Route::middleware('auth.jwt')->get('/me', function (Request $request) {
    $user = $request->get('authaction.user');
    return ['sub' => $user->sub];
});
```

Register `AuthAction` as a singleton in a ServiceProvider:

```php
$this->app->singleton(AuthAction::class, fn () =>
    new AuthAction(config('authaction.domain'), config('authaction.audience'))
);
```

## PSR-15 (Slim, Mezzio)

```php
use AuthAction\Middleware\PsrMiddleware;
use Slim\Factory\AppFactory;

$app = AppFactory::create();
$app->add(new PsrMiddleware($verifier, $responseFactory));

$app->get('/protected', function (Request $request, Response $response) {
    $user = $request->getAttribute('authaction.user');
    $response->getBody()->write(json_encode(['sub' => $user->sub]));
    return $response;
});
```

## Hosted MCP: choose endpoints in code

AuthAction can host an MCP server for your API. Mark the endpoints agents
may call; everything else stays private.

```php
use AuthAction\HostedMcp\HostedMcpTool;

class OrderController
{
    #[HostedMcpTool(description: 'Get one order', hideResponseFields: ['card'])]
    public function show(string $id) { ... }

    #[HostedMcpTool(name: 'createOrder', input: ['type' => 'object', 'properties' => ['item' => ['type' => 'string']]])]
    public function store(Request $request) { ... }
}
```

The tool name defaults to the method name. Other options: `readOnly`,
`enabled`, `in` (`['field' => 'query']`), and `method` for a route that serves
several methods.

**Laravel**: method and path come from your routes (closures need a `name`).
The package registers an artisan command:

```bash
php artisan authaction:mcp-export mcp-manifest.json
npx @authaction/cli hosted-mcp sync orders --manifest mcp-manifest.json
```

**Symfony**: method and path come from `#[Route]`.
`AttributeTools::collect([OrderController::class])` returns the tools;
for other frameworks, give `method:` and `path:` in the attribute. Then:

```php
McpManifest::writeTo('mcp-manifest.json', AttributeTools::collect([OrderController::class]));
```

## Login bridge: hosted MCP with your own login

When your API sits behind your own login rather than an OpenID provider,
add a login bridge: routes in your app that sign the person in with the
login you already have and hand AuthAction the credential your API
already accepts. Nothing changes in your API.

```php
use AuthAction\LoginBridge\{BridgeCredential, BridgeRefresh, BridgeUser, LoginBridge};

$bridge = new LoginBridge(
    domain: 'acme.eu.authaction.com',             // your AuthAction tenant
    issuer: 'https://app.example.com',            // add as a trusted issuer
    privateKeyPem: env('BRIDGE_PRIVATE_KEY'),     // RSA
    tokenUrl: 'https://app.example.com/authaction/token',
    revokeUrl: 'https://app.example.com/authaction/revoke', // optional
);

// GET /authaction/authorize (behind your login)
Route::get('/authaction/authorize', function (Request $r) use ($bridge) {
    $u = $r->user();
    return redirect($bridge->completeAuthorize($bridge->parseAuthorize($r->query()),
        new BridgeUser((string) $u->id, $u->email, $u->hasVerifiedEmail(), $u->name)));
})->middleware('auth');

// POST /authaction/token
Route::post('/authaction/token', fn (Request $r) => $bridge->token($r->post(),
    fn (BridgeUser $user) => ApiTokens::issue($user->sub),   // your API's credential
    fn (string $refreshToken) => ApiTokens::refresh($refreshToken), // BridgeRefresh, or null
)->toSymfony());

// POST /authaction/revoke (optional), GET /.well-known/jwks.json
Route::post('/authaction/revoke', fn (Request $r) => $bridge->revoke($r->post(), [ApiTokens::class, 'revoke'])->toSymfony());
Route::get('/.well-known/jwks.json', fn () => $bridge->jwks());
```

Exclude the token and revoke routes from CSRF protection: AuthAction calls
them server to server. With plain PHP, `$bridge->token($_POST, ...)->send()`.

Then in AuthAction add the trusted issuer (your issuer and JWKS URL), a
login bridge connection with your URLs, and pick the connection on your
hosted MCP server.

Every call to your token and revoke routes is signed by your AuthAction
tenant's key, so there is no shared secret. Sign-in uses PKCE. The bridge
keeps no state, so it runs on serverless functions; to also refuse a code
used twice, pass `useOnce` backed by your store.

## Exceptions

```php
use AuthAction\Exception\TokenExpiredException;
use AuthAction\Exception\TokenInvalidException;

try {
    $payload = $aa->verifyToken($token);
} catch (TokenExpiredException $e) {
    http_response_code(401);
    echo json_encode(['error' => 'Token has expired']);
} catch (TokenInvalidException $e) {
    http_response_code(401);
    echo json_encode(['error' => $e->getMessage()]);
}
```

## Environment variables

```bash
AUTHACTION_DOMAIN=your-tenant.eu.authaction.com
AUTHACTION_AUDIENCE=https://api.your-app.com
```

## License

MIT
