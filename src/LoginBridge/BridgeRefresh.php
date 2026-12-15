<?php

declare(strict_types=1);

namespace AuthAction\LoginBridge;

/** What your refresh handler returns for a valid refresh token. */
final class BridgeRefresh
{
    public function __construct(
        public readonly BridgeUser $user,
        public readonly BridgeCredential $credential,
    ) {}
}
