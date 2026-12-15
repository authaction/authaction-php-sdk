<?php

declare(strict_types=1);

namespace AuthAction\LoginBridge;

/** An answer to send back to AuthAction. */
final class BridgeResponse
{
    /** @param array<string, string> $headers */
    public function __construct(
        public readonly int $status,
        public readonly array $headers,
        public readonly string $body,
    ) {}

    /** Sends it with plain PHP. */
    public function send(): void
    {
        http_response_code($this->status);
        foreach ($this->headers as $k => $v) {
            header("{$k}: {$v}");
        }
        echo $this->body;
    }

    /** As a Laravel/Symfony response. */
    public function toSymfony(): \Symfony\Component\HttpFoundation\Response
    {
        return new \Symfony\Component\HttpFoundation\Response($this->body, $this->status, $this->headers);
    }
}
