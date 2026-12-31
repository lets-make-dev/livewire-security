<?php

namespace MakeDev\LivewireSecurity;

use RuntimeException;

/**
 * Sent to the error tracker when an IP is banned (or would be, in log mode),
 * so bans show up next to the errors that caused them. Never thrown.
 */
class IpBanned extends RuntimeException
{
    /**
     * @param  array<string, mixed>  $details
     */
    public function __construct(string $message, public readonly array $details = [])
    {
        parent::__construct($message);
    }

    /**
     * @return array<string, mixed>
     */
    public function context(): array
    {
        return $this->details;
    }
}
