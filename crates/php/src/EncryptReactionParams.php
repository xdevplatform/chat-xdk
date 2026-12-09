<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class EncryptReactionParams
{
    public function __construct(
        public string $emoji,
        public ?string $targetEvent = null,
        public ?string $conversationId = null,
        public ?string $targetMessageSequenceId = null,
        public ?string $senderId = null,
        public ?string $signingKeyVersion = null,
        public ?string $conversationKey = null,
        public ?string $conversationKeyVersion = null,
        public ?string $targetAttachmentId = null,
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
            'emoji' => $this->emoji,
            'conversationKey' => $this->conversationKey !== null ? '[REDACTED]' : null,
        ];
    }
}
