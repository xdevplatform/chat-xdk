<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class EncryptReplyParams
{
    /**
     * @param list<string>|null $replyToCkces
     * @param list<EntityDescriptor>|null $entities
     * @param list<AttachmentDescriptor>|null $attachments
     * @param list<EntityDescriptor>|null $replyToEntities
     * @param list<AttachmentDescriptor>|null $replyToAttachments
     * @param list<CallToAction>|null $ctas
     * @param list<string>|null $replyToEvents
     */
    public function __construct(
        public string $conversationId,
        public string $text,
        public ?string $replyToEvent = null,
        public ?string $replyToEditEvent = null,
        public ?array $replyToCkces = null,
        public ?string $senderId = null,
        public ?string $signingKeyVersion = null,
        public ?string $conversationKey = null,
        public ?string $conversationKeyVersion = null,
        public ?string $replyToSequenceId = null,
        public ?string $replyToMessageId = null,
        public ?string $replyToSenderId = null,
        public ?string $replyToText = null,
        public ?array $entities = null,
        public ?array $attachments = null,
        public ?array $replyToEntities = null,
        public ?array $replyToAttachments = null,
        public ?string $replyToAttachmentId = null,
        public ?QuickReply $quickReply = null,
        public ?array $ctas = null,
        public ?bool $shouldNotify = null,
        public ?int $ttlMsec = null,
        public ?array $replyToEvents = null,
    ) {
        if ($this->replyToEvent === '') {
            $this->replyToEvent = null;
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
