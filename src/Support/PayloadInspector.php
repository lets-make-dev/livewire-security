<?php

namespace MakeDev\LivewireSecurity\Support;

/**
 * Spots PHP object-injection / gadget-chain payloads in a raw request body.
 */
class PayloadInspector
{
    /**
     * A serialized PHP object header, e.g. O:38:"Illuminate\Broadcasting\BroadcastEvent".
     * The quote may be JSON-escaped (\") or percent-encoded (%22) on the wire.
     */
    protected const SERIALIZED_OBJECT = '/[OC]:\+?\d+:(?:\\\\{0,2}"|%22)[a-zA-Z_\\\\][a-zA-Z0-9_\\\\]*(?:\\\\{0,2}"|%22)/';

    /**
     * The signature that matched, or null when the body looks clean.
     */
    public function match(string $content): ?string
    {
        if (preg_match(self::SERIALIZED_OBJECT, $content, $m) === 1) {
            return 'serialized object '.substr($m[0], 0, 120);
        }

        // Form-encoded bodies hide the same tokens behind %5C (\) and friends.
        $decoded = str_contains($content, '%') ? rawurldecode($content) : $content;

        if ($decoded !== $content && preg_match(self::SERIALIZED_OBJECT, $decoded, $m) === 1) {
            return 'serialized object '.substr($m[0], 0, 120);
        }

        foreach ($this->tokens() as $token) {
            if (stripos($content, $token) !== false || ($decoded !== $content && stripos($decoded, $token) !== false)) {
                return $token;
            }
        }

        return null;
    }

    /**
     * @return list<string>
     */
    protected function tokens(): array
    {
        return array_values(array_filter(array_map('strval', array_merge(
            (array) config('livewire-security.payloads.tokens', []),
            (array) config('livewire-security.payloads.extra_tokens', []),
        )), fn (string $token) => $token !== ''));
    }
}
