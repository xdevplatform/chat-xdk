<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class EncryptFileParams
{
    public function __construct(
        public string $file,
        public string $eventB64,
        public string $mediaHashKey,
        public ?string $conversationKey = null,
        public ?string $conversationKeyVersion = null,
    ) {}

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'mediaHashKey' => $this->mediaHashKey,
            'conversationKey' => $this->conversationKey !== null ? '[REDACTED]' : null,
        ];
    }
}
