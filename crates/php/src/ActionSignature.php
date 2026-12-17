<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class ActionSignature implements \JsonSerializable
{
    public function __construct(
        public readonly string $messageId,
        public readonly string $encodedMessageEventDetail,
        public readonly MessageEventSignature $messageEventSignature,
    ) {}

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        $sig = isset($data['message_event_signature']) && is_array($data['message_event_signature'])
            ? $data['message_event_signature']
            : [];
        return new self(
            messageId: (string) ($data['message_id'] ?? ''),
            encodedMessageEventDetail: (string) ($data['encoded_message_event_detail'] ?? ''),
            messageEventSignature: MessageEventSignature::fromArray($sig),
        );
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'message_id' => $this->messageId,
            'encoded_message_event_detail' => $this->encodedMessageEventDetail,
            'message_event_signature' => $this->messageEventSignature->toArray(),
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function jsonSerialize(): array
    {
        return $this->toArray();
    }
}
