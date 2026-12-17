<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class SendRecovery
{
    public function __construct(
        public readonly SendRecoveryAction $action,
        public readonly string $conversationKeyVersion,
        public readonly ?PreparedConversationChange $keyChange = null,
    ) {}

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        $actionStr = (string) ($data['action'] ?? 'reencrypt');
        $action = SendRecoveryAction::tryFrom($actionStr) ?? SendRecoveryAction::Reencrypt;
        $keyChange = isset($data['key_change']) && is_array($data['key_change'])
            ? PreparedConversationChange::fromArray($data['key_change'])
            : null;

        return new self(
            action: $action,
            conversationKeyVersion: (string) ($data['conversation_key_version'] ?? ''),
            keyChange: $keyChange,
        );
    }
}
