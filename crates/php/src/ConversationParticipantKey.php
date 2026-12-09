<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class ConversationParticipantKey implements \JsonSerializable
{
    public function __construct(
        public readonly string $userId,
        public readonly string $encryptedConversationKey,
        public readonly string $publicKeyVersion,
    ) {}

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        return new self(
            userId: (string) ($data['user_id'] ?? ''),
            encryptedConversationKey: (string) ($data['encrypted_conversation_key'] ?? ''),
            publicKeyVersion: (string) ($data['public_key_version'] ?? ''),
        );
    }

    /**
     * @return array<string, string>
     */
    public function toArray(): array
    {
        return [
            'user_id' => $this->userId,
            'encrypted_conversation_key' => $this->encryptedConversationKey,
            'public_key_version' => $this->publicKeyVersion,
        ];
    }

    /**
     * @return array<string, string>
     */
    public function jsonSerialize(): array
    {
        return $this->toArray();
    }
}
