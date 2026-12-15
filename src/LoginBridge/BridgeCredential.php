<?php

declare(strict_types=1);

namespace AuthAction\LoginBridge;

/** The credential your API accepts. $expiresIn in seconds. */
final class BridgeCredential
{
    public function __construct(
        public readonly string $accessToken,
        public readonly ?int $expiresIn = null,
        public readonly ?string $refreshToken = null,
    ) {}

    /** @return array<string, mixed> */
    public function toArray(): array
    {
        $out = ['access_token' => $this->accessToken];
        if ($this->expiresIn !== null && $this->expiresIn > 0) {
            $out['expires_in'] = $this->expiresIn;
        }
        if ($this->refreshToken !== null) {
            $out['refresh_token'] = $this->refreshToken;
        }
        return $out;
    }
}
