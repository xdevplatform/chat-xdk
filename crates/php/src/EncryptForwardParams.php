<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class EncryptForwardParams
{
    /**
     * @param list<EntityDescriptor>|null $forwardedEntities
     * @param list<EntityDescriptor>|null $entities
     * @param list<AttachmentDescriptor>|null $attachments
     */
    public function __construct(
        public string $conversationId,
        public string $forwardedText,
        public ?array $forwardedEntities = null,
        public ?string $text = null,
        public ?array $entities = null,
        public ?array $attachments = null,
        public ?string $senderId = null,
        public ?string $signingKeyVersion = null,
        public ?string $conversationKey = null,
        public ?string $conversationKeyVersion = null,
        public ?bool $shouldNotify = null,
        public ?int $ttlMsec = null,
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
