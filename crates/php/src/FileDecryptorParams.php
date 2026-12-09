<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class FileDecryptorParams
{
    /**
     * @param array<string, string>|null $conversationKeys
     */
    public function __construct(
        public string $eventB64,
        public string $mediaHashKey,
        public ?array $conversationKeys = null,
    ) {}

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'mediaHashKey' => $this->mediaHashKey,
            'conversationKeys' => '[REDACTED]',
        ];
    }
}
