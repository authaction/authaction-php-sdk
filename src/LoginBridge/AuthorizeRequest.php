<?php

declare(strict_types=1);

namespace AuthAction\LoginBridge;

/** A checked authorize request, to keep (e.g. in the session) while the person signs in. */
final class AuthorizeRequest
{
    public function __construct(
        public readonly string $redirectUri,
        public readonly string $state,
        public readonly string $codeChallenge,
    ) {}
}
