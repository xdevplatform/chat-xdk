<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class EncryptMessageParams
{
    /**
     * @param list<EntityDescriptor>|null $entities
     * @param list<AttachmentDescriptor>|null $attachments
     * @param list<CallToAction>|null $ctas
     */
    public function __construct(
        public string $conversationId,
        public string $text,
        public ?string $senderId = null,
        public ?string $signingKeyVersion = null,
        public ?string $conversationKey = null,
        public ?string $conversationKeyVersion = null,
        public ?array $entities = null,
        public ?array $attachments = null,
        public ?QuickReply $quickReply = null,
        public ?array $ctas = null,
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
            'conversationKeyVersion' => $this->conversationKeyVersion,
        ];
    }
}
