<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class GroupDescriptionChangeParams
{
    public function __construct(
        public string $conversationId,
        public string $newDescription,
        public ?string $senderId = null,
        public ?string $signingKeyVersion = null,
        public ?string $conversationKey = null,
        public ?string $conversationKeyVersion = null,
    ) {}

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'conversationId' => $this->conversationId,
            'conversationKey' => $this->conversationKey !== null ? '[REDACTED]' : null,
        ];
    }
}
