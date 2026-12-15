<?php

declare(strict_types=1);

namespace AuthAction\HostedMcp;

/** A tool or manifest the hosted MCP server would refuse. */
final class McpManifestException extends \InvalidArgumentException
{
    public function __construct(string $message, public readonly ?string $tool = null)
    {
        parent::__construct($tool !== null ? "MCP tool \"{$tool}\": {$message}" : $message);
    }
}
