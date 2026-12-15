<?php

declare(strict_types=1);

namespace AuthAction\LoginBridge;

/** A request the login bridge refuses, with its OAuth error code and HTTP status. */
final class LoginBridgeException extends \RuntimeException
{
    public function __construct(public readonly string $error, string $message, public readonly int $status = 400)
    {
        parent::__construct($message);
    }
}
