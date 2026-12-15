<?php

declare(strict_types=1);

namespace AuthAction\LoginBridge;

/** The person your login signed in. $sub is your stable id for them. */
final class BridgeUser
{
    public function __construct(
        public readonly string $sub,
        public readonly ?string $email = null,
        public readonly bool $emailVerified = false,
        public readonly ?string $name = null,
    ) {}

    /** @return array<string, mixed> */
    public function toArray(): array
    {
        return array_filter(['sub' => $this->sub, 'email' => $this->email, 'email_verified' => $this->emailVerified, 'name' => $this->name],
            static fn ($v) => $v !== null);
    }

    /** @param array<string, mixed> $a */
    public static function fromArray(array $a): self
    {
        return new self((string) $a['sub'], $a['email'] ?? null, ($a['email_verified'] ?? false) === true, $a['name'] ?? null);
    }
}
