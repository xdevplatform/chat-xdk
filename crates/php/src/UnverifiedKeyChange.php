<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class UnverifiedKeyChange
{
    public function __construct(
        public readonly UnverifiedKeyChangeReason $reason,
        public readonly bool $keyDropped,
        public readonly ?string $conversationId,
        public readonly string $conversationKeyVersion,
        public readonly ?string $senderId,
        public readonly ?string $publicKeyVersion,
    ) {}

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        $reasonStr = (string) ($data['reason'] ?? 'Unverifiable');
        $reason = UnverifiedKeyChangeReason::tryFrom($reasonStr) ?? UnverifiedKeyChangeReason::Unverifiable;

        return new self(
            reason: $reason,
            keyDropped: ($data['key_dropped'] ?? false) === true,
            conversationId: isset($data['conversation_id']) ? (string) $data['conversation_id'] : null,
            conversationKeyVersion: (string) ($data['conversation_key_version'] ?? ''),
            senderId: isset($data['sender_id']) ? (string) $data['sender_id'] : null,
            publicKeyVersion: isset($data['public_key_version']) ? (string) $data['public_key_version'] : null,
        );
    }
}
