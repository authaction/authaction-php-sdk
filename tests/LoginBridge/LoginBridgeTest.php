<?php

declare(strict_types=1);

namespace AuthAction\Tests\LoginBridge;

use AuthAction\LoginBridge\BridgeCredential;
use AuthAction\LoginBridge\BridgeRefresh;
use AuthAction\LoginBridge\BridgeResponse;
use AuthAction\LoginBridge\BridgeUser;
use AuthAction\LoginBridge\LoginBridge;
use AuthAction\LoginBridge\LoginBridgeException;
use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class LoginBridgeTest extends TestCase
{
    private const DOMAIN = 'acme.eu.authaction.com';
    private const CLIENT_ID = 'https://' . self::DOMAIN;
    private const TOKEN_URL = 'https://app.example.com/authaction/token';
    private const REVOKE_URL = 'https://app.example.com/authaction/revoke';
    private const CALLBACK = self::CLIENT_ID . '/oauth2/login/callback';

    private static string $bridgeKey;
    private static string $tenantKey;
    private static string $otherKey;
    private array $issued = [];

    public static function setUpBeforeClass(): void
    {
        $gen = static function (): string {
            openssl_pkey_export(openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]), $pem);
            return $pem;
        };
        self::$bridgeKey = $gen();
        self::$tenantKey = $gen();
        self::$otherKey = $gen();
    }

    private static function b64(string $s): string
    {
        return rtrim(strtr(base64_encode($s), '+/', '-_'), '=');
    }

    private static function tenantJwks(): array
    {
        $d = openssl_pkey_get_details(openssl_pkey_get_private(self::$tenantKey))['rsa'];
        return ['keys' => [['kty' => 'RSA', 'kid' => 'tenant-1', 'alg' => 'RS256', 'use' => 'sig', 'n' => self::b64($d['n']), 'e' => self::b64($d['e'])]]];
    }

    private static function user(): BridgeUser
    {
        return new BridgeUser('user-42', 'p@example.com', true, 'Pat');
    }

    private function bridge(?string $key = null, ?callable $clock = null, array $hosts = []): LoginBridge
    {
        $seen = [];
        return new LoginBridge(
            domain: self::DOMAIN,
            issuer: 'https://app.example.com',
            privateKeyPem: $key ?? self::$bridgeKey,
            tokenUrl: self::TOKEN_URL,
            revokeUrl: self::REVOKE_URL,
            callbackHosts: $hosts,
            useOnce: function (string $id) use (&$seen): bool {
                if (isset($seen[$id])) {
                    return false;
                }
                return $seen[$id] = true;
            },
            tenantJwks: self::tenantJwks(),
            clock: $clock,
        );
    }

    private static function assertion(string $aud = self::TOKEN_URL, string $iss = self::CLIENT_ID, ?string $sub = null, ?string $key = null, ?int $exp = null): string
    {
        $now = time();
        return JWT::encode(['iss' => $iss, 'sub' => $sub ?? $iss, 'aud' => $aud, 'jti' => bin2hex(random_bytes(8)), 'iat' => $now, 'exp' => $exp ?? $now + 60],
            $key ?? self::$tenantKey, 'RS256', 'tenant-1');
    }

    private static function authorize(string $verifier, array $over = []): array
    {
        return $over + [
            'client_id' => self::CLIENT_ID, 'redirect_uri' => self::CALLBACK, 'response_type' => 'code', 'state' => 'st-1',
            'code_challenge' => self::b64(hash('sha256', $verifier, true)), 'code_challenge_method' => 'S256',
        ];
    }

    private static function query(string $url): array
    {
        parse_str((string) parse_url($url, PHP_URL_QUERY), $q);
        return $q;
    }

    /** @return array{0: string, 1: string, 2: string} verifier, code, redirect */
    private function signIn(LoginBridge $b, ?BridgeUser $user = null): array
    {
        $verifier = self::b64(random_bytes(32));
        $redirect = $b->completeAuthorize($b->parseAuthorize(self::authorize($verifier)), $user ?? self::user());
        return [$verifier, self::query($redirect)['code'], $redirect];
    }

    private function exchange(LoginBridge $b, string $code, string $verifier, array $over = []): BridgeResponse
    {
        return $b->token($over + [
            'grant_type' => 'authorization_code', 'code' => $code, 'code_verifier' => $verifier, 'redirect_uri' => self::CALLBACK,
            'client_id' => self::CLIENT_ID, 'client_assertion_type' => LoginBridge::JWT_BEARER, 'client_assertion' => self::assertion(),
        ], fn (BridgeUser $u) => $this->issue($u), fn (string $rt) => self::refresh($rt));
    }

    private function issue(BridgeUser $u): BridgeCredential
    {
        $this->issued[] = $u;
        return new BridgeCredential('api-at-1', 900, 'api-rt-1');
    }

    private static function refresh(string $rt): ?BridgeRefresh
    {
        return $rt === 'api-rt-1' ? new BridgeRefresh(self::user(), new BridgeCredential('api-at-2', 900, 'api-rt-2')) : null;
    }

    private static function body(BridgeResponse $r): array
    {
        return json_decode($r->body, true);
    }

    public function testEndToEndSignInWithAnAssertionAuthActionCanVerify(): void
    {
        $b = $this->bridge();
        [$verifier, $code, $redirect] = $this->signIn($b);
        $this->assertStringStartsWith(self::CALLBACK . '?', $redirect);
        $this->assertSame('st-1', self::query($redirect)['state']);
        $r = $this->exchange($b, $code, $verifier);
        $this->assertSame(200, $r->status, $r->body);
        $this->assertSame('no-store', $r->headers['Cache-Control']);
        $this->assertSame(['access_token' => 'api-at-1', 'expires_in' => 900, 'refresh_token' => 'api-rt-1'], self::body($r)['credential']);
        $this->assertEquals([self::user()], $this->issued);

        $claims = JWT::decode(self::body($r)['assertion'], JWK::parseKeySet($b->jwks(), 'RS256'));
        $this->assertSame('https://app.example.com', $claims->iss);
        $this->assertSame(self::CLIENT_ID, $claims->aud);
        $this->assertSame('user-42', $claims->sub);
        $this->assertTrue($claims->email_verified);
        $this->assertNotEmpty($claims->jti);
        $this->assertLessThanOrEqual(300, $claims->exp - $claims->iat);
    }

    public function testJwksIsPublicOnly(): void
    {
        $key = $this->bridge()->jwks()['keys'][0];
        $this->assertArrayNotHasKey('d', $key);
        $this->assertSame(['kty', 'n', 'e', 'kid', 'alg', 'use'], array_keys($key));
    }

    public static function badAuthorize(): iterable
    {
        yield 'client' => [['client_id' => 'https://evil.example.com']];
        yield 'host' => [['redirect_uri' => 'https://evil.example.com/oauth2/login/callback']];
        yield 'path' => [['redirect_uri' => self::CLIENT_ID . '/somewhere']];
        yield 'http' => [['redirect_uri' => 'http://' . self::DOMAIN . '/oauth2/login/callback']];
        yield 'plain' => [['code_challenge_method' => 'plain']];
        yield 'state' => [['state' => '']];
        yield 'type' => [['response_type' => 'token']];
    }

    #[DataProvider('badAuthorize')]
    public function testRefusesBadAuthorize(array $over): void
    {
        $this->expectException(LoginBridgeException::class);
        $this->bridge()->parseAuthorize(self::authorize(str_repeat('v', 43), $over));
    }

    public function testCustomDomainCallbackAndDeny(): void
    {
        $cb = 'https://login.acme.com/oauth2/login/callback';
        $this->assertSame($cb, $this->bridge(hosts: ['login.acme.com'])->parseAuthorize(self::authorize('v', ['redirect_uri' => $cb]))->redirectUri);
        $b = $this->bridge();
        $this->assertSame(['error' => 'access_denied', 'state' => 'st-1'], self::query($b->denyAuthorize($b->parseAuthorize(self::authorize('v')))));
    }

    public function testRefusesWrongVerifierReuseRedirectChangeForeignAndExpiredCodes(): void
    {
        $b = $this->bridge();
        [, $code] = $this->signIn($b);
        $this->assertSame(400, $this->exchange($b, $code, str_repeat('x', 43))->status);

        [$v, $code] = $this->signIn($b);
        $this->assertSame(200, $this->exchange($b, $code, $v)->status);
        $again = $this->exchange($b, $code, $v);
        $this->assertSame(400, $again->status);
        $this->assertSame('invalid_grant', self::body($again)['error']);

        [$v, $code] = $this->signIn($b);
        $this->assertSame(400, $this->exchange($b, $code, $v, ['redirect_uri' => 'https://login.acme.com/oauth2/login/callback'])->status);

        [$v, $code] = $this->signIn($this->bridge(self::$otherKey));
        $this->assertSame(400, $this->exchange($b, $code, $v)->status);

        [$v, $code] = $this->signIn($b);
        $later = $this->bridge(clock: static fn () => time() + 120);
        $expired = $this->exchange($later, $code, $v);
        $this->assertSame(400, $expired->status, $expired->body);
        $this->assertSame('invalid_grant', self::body($expired)['error']);
        $this->assertCount(1, $this->issued);
    }

    public static function badAssertions(): iterable
    {
        $other = 'https://other.eu.authaction.com';
        yield 'none' => [fn () => ''];
        yield 'audience' => [fn () => self::assertion(aud: 'https://elsewhere.example.com')];
        yield 'key' => [fn () => self::assertion(key: self::$otherKey)];
        yield 'tenant' => [fn () => self::assertion(iss: $other)];
        yield 'issuer' => [fn () => self::assertion(iss: $other, sub: self::CLIENT_ID)];
        yield 'subject' => [fn () => self::assertion(sub: $other)];
        yield 'expired' => [fn () => self::assertion(exp: time() - 10)];
    }

    #[DataProvider('badAssertions')]
    public function testRefusesBadClientAssertions(callable $assertion): void
    {
        $b = $this->bridge();
        [$v, $code] = $this->signIn($b);
        $r = $this->exchange($b, $code, $v, ['client_assertion' => $assertion()]);
        $this->assertSame(401, $r->status, $r->body);
        $this->assertSame('invalid_client', self::body($r)['error']);
        $this->assertSame([], $this->issued);
    }

    public function testRefusesAReplayedClientAssertion(): void
    {
        $b = $this->bridge();
        $a = self::assertion();
        [$v, $code] = $this->signIn($b);
        $this->assertSame(200, $this->exchange($b, $code, $v, ['client_assertion' => $a])->status);
        [$v, $code] = $this->signIn($b);
        $this->assertSame(401, $this->exchange($b, $code, $v, ['client_assertion' => $a])->status);
    }

    public function testRefreshAndInvalidGrant(): void
    {
        $b = $this->bridge();
        $form = fn (string $rt, string $grant = 'refresh_token') => [
            'grant_type' => $grant, 'refresh_token' => $rt, 'client_id' => self::CLIENT_ID,
            'client_assertion_type' => LoginBridge::JWT_BEARER, 'client_assertion' => self::assertion(),
        ];
        $issue = fn (BridgeUser $u) => $this->issue($u);
        $refresh = fn (string $rt) => self::refresh($rt);
        $ok = $b->token($form('api-rt-1'), $issue, $refresh);
        $this->assertSame(200, $ok->status);
        $this->assertSame('api-at-2', self::body($ok)['credential']['access_token']);
        $gone = $b->token($form('api-rt-old'), $issue, $refresh);
        $this->assertSame(400, $gone->status);
        $this->assertSame('invalid_grant', self::body($gone)['error']);
        $this->assertSame('unsupported_grant_type', self::body($b->token($form('x', 'password'), $issue, $refresh))['error']);
    }

    public function testRevokeOnlyForAnAuthenticatedCall(): void
    {
        $b = $this->bridge();
        $revoked = [];
        $revoke = function (string $t) use (&$revoked) { $revoked[] = $t; };
        $base = ['token' => 'api-rt-1', 'client_id' => self::CLIENT_ID, 'client_assertion_type' => LoginBridge::JWT_BEARER];
        $this->assertSame(401, $b->revoke($base + ['client_assertion' => self::assertion(aud: self::TOKEN_URL)], $revoke)->status);
        $this->assertSame([], $revoked);
        $this->assertSame(200, $b->revoke($base + ['client_assertion' => self::assertion(aud: self::REVOKE_URL)], $revoke)->status);
        $this->assertSame(['api-rt-1'], $revoked);
    }

    public function testEmailVerifiedOnlyWhenYourAppSaysSo(): void
    {
        $b = $this->bridge();
        [$v, $code] = $this->signIn($b, new BridgeUser('u', 'x@example.com'));
        $claims = JWT::decode(self::body($this->exchange($b, $code, $v))['assertion'], JWK::parseKeySet($b->jwks(), 'RS256'));
        $this->assertFalse($claims->email_verified);
    }
}
