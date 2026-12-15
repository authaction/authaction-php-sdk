<?php

declare(strict_types=1);

namespace AuthAction\LoginBridge;

use AuthAction\CurlHttpClient;
use AuthAction\HttpClientInterface;
use Firebase\JWT\JWK;
use Firebase\JWT\JWT;

/**
 * A login bridge lets an AuthAction hosted MCP server sign people in with
 * your own login and call your API with the credential it already accepts.
 * You add two routes (authorize and token, revoke optional); this class does
 * the protocol: it checks AuthAction's requests, makes the one-time code,
 * signs the identity assertion and shapes every answer.
 *
 * It keeps no state, so it runs on serverless functions. Pass $useOnce to
 * also refuse a code or client assertion used twice.
 */
final class LoginBridge
{
    public const JWT_BEARER = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';
    private const CODE_SECONDS = 60;
    private const ASSERTION_SECONDS = 120;
    private const CLIENT_ASSERTION_MAX_AGE = 300;
    private const CALLBACK_PATH = '/oauth2/login/callback';

    public readonly string $clientId;
    /** @var array<string, true> */
    private array $callbackHosts;
    private \OpenSSLAsymmetricKey $key;
    private string $privatePem;
    /** @var array<string, string> */
    private array $jwk;
    private string $codeKey;
    private ?array $tenantJwks;
    private HttpClientInterface $http;
    /** @var callable(): int */
    private $clock;

    /**
     * @param string        $domain        Your AuthAction tenant domain, e.g. acme.eu.authaction.com.
     * @param string        $issuer        Issuer of your identity assertions: add it in AuthAction as a trusted issuer.
     * @param string        $privateKeyPem Your RSA private key (PEM).
     * @param string        $tokenUrl      Your token route's public URL, exactly as entered in AuthAction.
     * @param string|null   $revokeUrl     Your revoke route's public URL, if you have one.
     * @param string|null   $keyId         Key id for your JWKS. Defaults to the key's thumbprint.
     * @param string[]      $callbackHosts Hosts AuthAction may send people back to, besides $domain.
     * @param callable(string, int): bool|null $useOnce Return false when the id (with its expiry) was already seen.
     * @param array|null    $tenantJwks    Your tenant's JWKS, instead of fetching it. For tests.
     */
    public function __construct(
        string $domain,
        private readonly string $issuer,
        string $privateKeyPem,
        private readonly string $tokenUrl,
        private readonly ?string $revokeUrl = null,
        ?string $keyId = null,
        array $callbackHosts = [],
        private $useOnce = null,
        ?array $tenantJwks = null,
        ?HttpClientInterface $http = null,
        ?callable $clock = null,
    ) {
        $domain = rtrim((string) preg_replace('~^https?://~', '', $domain), '/');
        $this->clientId = "https://{$domain}";
        $this->callbackHosts = [];
        foreach ([$domain, ...$callbackHosts] as $h) {
            $this->callbackHosts[strtolower($h)] = true;
        }
        $key = openssl_pkey_get_private($privateKeyPem);
        $details = $key ? openssl_pkey_get_details($key) : false;
        if (!$key || !$details || $details['type'] !== OPENSSL_KEYTYPE_RSA) {
            throw new \InvalidArgumentException('The login bridge key must be an RSA private key (PEM)');
        }
        $this->key = $key;
        openssl_pkey_export($key, $pkcs8);
        $this->privatePem = $pkcs8;
        $n = self::b64($details['rsa']['n']);
        $e = self::b64($details['rsa']['e']);
        $kid = $keyId ?? self::b64(hash('sha256', '{"e":"' . $e . '","kty":"RSA","n":"' . $n . '"}', true));
        $this->jwk = ['kty' => 'RSA', 'n' => $n, 'e' => $e, 'kid' => $kid, 'alg' => 'RS256', 'use' => 'sig'];
        // The code is encrypted with a key derived from the signing key, so
        // there is no second secret to keep.
        $der = base64_decode(preg_replace('~-----[^-]+-----|\s~', '', $pkcs8));
        $this->codeKey = hash_hkdf('sha256', $der, 32, 'authaction login bridge code', $this->clientId);
        $this->tenantJwks = $tenantJwks;
        $this->http = $http ?? new CurlHttpClient();
        $this->clock = $clock ?? static fn (): int => time();
    }

    /**
     * Checks the request AuthAction sent to your authorize route.
     *
     * @param array<string, mixed> $query
     */
    public function parseAuthorize(array $query): AuthorizeRequest
    {
        $get = static fn (string $k): string => is_string($query[$k] ?? null) ? $query[$k] : '';
        if ($get('client_id') !== $this->clientId) {
            throw new LoginBridgeException('invalid_request', 'Unknown client_id');
        }
        $redirect = $get('redirect_uri');
        $u = parse_url($redirect);
        $host = strtolower(($u['host'] ?? '') . (isset($u['port']) ? ':' . $u['port'] : ''));
        if (!is_array($u) || ($u['scheme'] ?? '') !== 'https' || !isset($this->callbackHosts[$host])
            || ($u['path'] ?? '') !== self::CALLBACK_PATH || isset($u['query']) || isset($u['fragment']) || isset($u['user'])) {
            throw new LoginBridgeException('invalid_request', 'redirect_uri is not an AuthAction callback for this tenant');
        }
        if ($get('response_type') !== 'code') {
            throw new LoginBridgeException('unsupported_response_type', 'response_type must be code');
        }
        $challenge = $get('code_challenge');
        if ($get('code_challenge_method') !== 'S256' || !preg_match('~^[A-Za-z0-9_-]{43}$~', $challenge)) {
            throw new LoginBridgeException('invalid_request', 'PKCE with S256 is required');
        }
        if ($get('state') === '') {
            throw new LoginBridgeException('invalid_request', 'state is required');
        }
        return new AuthorizeRequest($redirect, $get('state'), $challenge);
    }

    /** After your login: the URL to redirect the person to, with a one-time code. */
    public function completeAuthorize(AuthorizeRequest $request, BridgeUser $user): string
    {
        if ($user->sub === '') {
            throw new \InvalidArgumentException('user sub is required');
        }
        $claims = json_encode([
            'user' => $user->toArray(),
            'cc' => $request->codeChallenge,
            'ru' => $request->redirectUri,
            'aud' => $this->clientId,
            'jti' => bin2hex(random_bytes(16)),
            'exp' => ($this->clock)() + self::CODE_SECONDS,
        ], JSON_THROW_ON_ERROR);
        $nonce = random_bytes(12);
        $sealed = openssl_encrypt($claims, 'aes-256-gcm', $this->codeKey, OPENSSL_RAW_DATA, $nonce, $tag, $this->clientId, 16);
        return self::withParams($request->redirectUri, ['code' => self::b64($nonce . $sealed . $tag), 'state' => $request->state]);
    }

    /** Where to send the person when your login fails or they cancel. */
    public function denyAuthorize(AuthorizeRequest $request, string $error = 'access_denied'): string
    {
        return self::withParams($request->redirectUri, ['error' => $error, 'state' => $request->state]);
    }

    /**
     * Your token route: pass the form body ($_POST); send back what it returns.
     *
     * @param array<string, mixed>                      $form
     * @param callable(BridgeUser): BridgeCredential     $issue   Issue your API credential for someone who just signed in.
     * @param callable(string): (BridgeRefresh|null)     $refresh Exchange one of your refresh tokens; null when no longer valid.
     */
    public function token(array $form, callable $issue, callable $refresh): BridgeResponse
    {
        $get = static fn (string $k): string => is_string($form[$k] ?? null) ? $form[$k] : '';
        try {
            $this->authenticateClient($form, $this->tokenUrl);
            switch ($get('grant_type')) {
                case 'authorization_code':
                    $code = $this->openCode($get('code'));
                    $challenge = self::b64(hash('sha256', $get('code_verifier'), true));
                    if (!hash_equals((string) ($code['cc'] ?? ''), $challenge) || $get('redirect_uri') !== ($code['ru'] ?? null)) {
                        throw new LoginBridgeException('invalid_grant', 'PKCE or redirect_uri does not match');
                    }
                    $this->once('code:' . $code['jti'], (int) $code['exp']);
                    $user = BridgeUser::fromArray($code['user']);
                    return $this->answer($user, $issue($user));
                case 'refresh_token':
                    $result = $refresh($get('refresh_token'));
                    if ($result === null) {
                        throw new LoginBridgeException('invalid_grant', 'The refresh token is no longer valid');
                    }
                    return $this->answer($result->user, $result->credential);
                default:
                    throw new LoginBridgeException('unsupported_grant_type', 'Use authorization_code or refresh_token');
            }
        } catch (LoginBridgeException $e) {
            return self::error($e);
        }
    }

    /**
     * Your revoke route (optional): revoke the refresh token in your app.
     *
     * @param array<string, mixed>    $form
     * @param callable(string): void  $revoke
     */
    public function revoke(array $form, callable $revoke): BridgeResponse
    {
        try {
            if ($this->revokeUrl === null) {
                throw new LoginBridgeException('invalid_request', 'revokeUrl is not configured');
            }
            $this->authenticateClient($form, $this->revokeUrl);
            if (is_string($form['token'] ?? null) && $form['token'] !== '') {
                $revoke($form['token']);
            }
            return new BridgeResponse(200, ['Cache-Control' => 'no-store'], '');
        } catch (LoginBridgeException $e) {
            return self::error($e);
        }
    }

    /**
     * Your public key: serve it as JSON at your trusted issuer's JWKS URL.
     *
     * @return array{keys: array<int, array<string, string>>}
     */
    public function jwks(): array
    {
        return ['keys' => [$this->jwk]];
    }

    /** RFC 7523: AuthAction signs with your tenant's key, for this URL. */
    private function authenticateClient(array $form, string $audience): void
    {
        $assertion = $form['client_assertion'] ?? null;
        if (($form['client_assertion_type'] ?? null) !== self::JWT_BEARER || !is_string($assertion) || $assertion === '') {
            throw new LoginBridgeException('invalid_client', 'A client assertion is required', 401);
        }
        if (array_key_exists('client_id', $form) && $form['client_id'] !== $this->clientId) {
            throw new LoginBridgeException('invalid_client', 'Unknown client', 401);
        }
        try {
            $claims = JWT::decode($assertion, JWK::parseKeySet($this->tenantKeys(), 'RS256'));
            $aud = isset($claims->aud) ? (array) $claims->aud : [];
            if (($claims->iss ?? null) !== $this->clientId) {
                throw new \UnexpectedValueException('issuer is not the client');
            }
            if (($claims->sub ?? null) !== $this->clientId) {
                throw new \UnexpectedValueException('subject is not the client');
            }
            if (!in_array($audience, $aud, true)) {
                throw new \UnexpectedValueException('audience is not this URL');
            }
            if (!isset($claims->exp, $claims->iat) || ($this->clock)() - (int) $claims->iat > self::CLIENT_ASSERTION_MAX_AGE) {
                throw new \UnexpectedValueException('exp and a recent iat are required');
            }
            if (!is_string($claims->jti ?? null) || $claims->jti === '') {
                throw new \UnexpectedValueException('jti is required');
            }
            $this->once('client:' . $claims->jti, (int) $claims->exp);
        } catch (\Throwable $e) {
            throw new LoginBridgeException('invalid_client', 'Client assertion refused: ' . $e->getMessage(), 401);
        }
    }

    private function tenantKeys(): array
    {
        if ($this->tenantJwks === null) {
            $url = "{$this->clientId}/.well-known/jwks.json";
            $res = $this->http->request('GET', $url);
            $decoded = json_decode($res['body'], true);
            if ($res['status'] !== 200 || !is_array($decoded)) {
                throw new \RuntimeException("Could not fetch {$url}");
            }
            $this->tenantJwks = $decoded;
        }
        return $this->tenantJwks;
    }

    private function once(string $id, int $expiresAt): void
    {
        if ($this->useOnce !== null && !($this->useOnce)($id, $expiresAt)) {
            throw new LoginBridgeException('invalid_grant', 'Already used');
        }
    }

    private function openCode(string $code): array
    {
        $invalid = new LoginBridgeException('invalid_grant', 'The code is invalid or expired');
        $raw = base64_decode(strtr($code, '-_', '+/'), true);
        if ($raw === false || strlen($raw) < 29) {
            throw $invalid;
        }
        $plain = openssl_decrypt(substr($raw, 12, -16), 'aes-256-gcm', $this->codeKey, OPENSSL_RAW_DATA,
            substr($raw, 0, 12), substr($raw, -16), $this->clientId);
        $claims = $plain === false ? null : json_decode($plain, true);
        if (!is_array($claims) || ($claims['aud'] ?? null) !== $this->clientId || !is_int($claims['exp'] ?? null)
            || ($this->clock)() > $claims['exp']) {
            throw $invalid;
        }
        return $claims;
    }

    private function answer(BridgeUser $user, BridgeCredential $credential): BridgeResponse
    {
        $now = ($this->clock)();
        $claims = [
            'iss' => $this->issuer,
            'aud' => $this->clientId,
            'sub' => $user->sub,
            'jti' => bin2hex(random_bytes(16)),
            'iat' => $now,
            'exp' => $now + self::ASSERTION_SECONDS,
        ];
        if ($user->email !== null) {
            $claims['email'] = $user->email;
            $claims['email_verified'] = $user->emailVerified;
        }
        if ($user->name !== null) {
            $claims['name'] = $user->name;
        }
        $assertion = JWT::encode($claims, $this->privatePem, 'RS256', $this->jwk['kid']);
        return self::json(200, ['assertion' => $assertion, 'credential' => $credential->toArray()]);
    }

    private static function error(LoginBridgeException $e): BridgeResponse
    {
        return self::json($e->status, ['error' => $e->error, 'error_description' => $e->getMessage()]);
    }

    private static function json(int $status, array $body): BridgeResponse
    {
        return new BridgeResponse($status, ['Content-Type' => 'application/json', 'Cache-Control' => 'no-store'],
            json_encode($body, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR));
    }

    private static function withParams(string $url, array $params): string
    {
        return $url . (str_contains($url, '?') ? '&' : '?') . http_build_query($params, '', '&', PHP_QUERY_RFC3986);
    }

    private static function b64(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }
}
