<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class DecryptedEvent
{
    /**
     * @param array<string, mixed> $event
     */
    public function __construct(
        public readonly array $event,
        public readonly ?string $originalB64 = null,
    ) {}

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        return new self(
            event: isset($data['event']) && is_array($data['event']) ? $data['event'] : [],
            originalB64: isset($data['original_b64']) ? (string) $data['original_b64'] : null,
        );
    }
}
