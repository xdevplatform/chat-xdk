<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class ConversationKeyRecord implements \JsonSerializable
{
    public function __construct(
        public readonly string $keyVersion = '',
        public readonly string $conversationId = '',
        public readonly string $encodedEvent = '',
    ) {}

    /**
     * @param self|array<string, mixed> $data
     */
    public static function fromArray(self|array $data): self
    {
        if ($data instanceof self) {
            return $data;
        }
        return new self(
            keyVersion: (string) ($data['key_version'] ?? $data['keyVersion'] ?? ''),
            conversationId: (string) ($data['conversation_id'] ?? $data['conversationId'] ?? ''),
            encodedEvent: (string) ($data['encoded_event'] ?? $data['encodedEvent'] ?? ''),
        );
    }

    /**
     * @return array{key_version: string, conversation_id: string, encoded_event: string}
     */
    public function toArray(): array
    {
        return [
            'key_version' => $this->keyVersion,
            'conversation_id' => $this->conversationId,
            'encoded_event' => $this->encodedEvent,
        ];
    }

    /**
     * @return array{key_version: string, conversation_id: string, encoded_event: string}
     */
    public function jsonSerialize(): array
    {
        return $this->toArray();
    }
}
