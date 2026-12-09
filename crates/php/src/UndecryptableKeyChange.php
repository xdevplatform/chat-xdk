<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class UndecryptableKeyChange
{
    public function __construct(
        public readonly UndecryptableKeyChangeReason $reason,
        public readonly ?string $conversationId,
        public readonly string $conversationKeyVersion,
        public readonly ?string $senderId,
    ) {}

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        $reasonStr = (string) ($data['reason'] ?? 'DecryptionFailed');
        $reason = UndecryptableKeyChangeReason::tryFrom($reasonStr) ?? UndecryptableKeyChangeReason::DecryptionFailed;

        return new self(
            reason: $reason,
            conversationId: isset($data['conversation_id']) ? (string) $data['conversation_id'] : null,
            conversationKeyVersion: (string) ($data['conversation_key_version'] ?? ''),
            senderId: isset($data['sender_id']) ? (string) $data['sender_id'] : null,
        );
    }
}
