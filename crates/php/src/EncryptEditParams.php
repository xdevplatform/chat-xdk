<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class EncryptEditParams
{
    /**
     * @param list<EntityDescriptor>|null $entities
     */
    public function __construct(
        public string $updatedText,
        public ?string $targetEvent = null,
        public ?array $entities = null,
        public ?string $conversationId = null,
        public ?string $targetMessageSequenceId = null,
        public ?string $targetMessageId = null,
        public ?string $senderId = null,
        public ?string $signingKeyVersion = null,
        public ?string $conversationKey = null,
        public ?string $conversationKeyVersion = null,
    ) {
        if ($this->targetEvent === '') {
            $this->targetEvent = null;
        }
    }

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
