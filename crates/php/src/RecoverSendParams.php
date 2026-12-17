<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class RecoverSendParams
{
    /**
     * @param list<string>|null $memberIds
     * @param list<ConversationKeyRecord|array<string, mixed>>|null $conversationKeys
     * @param array<string, list<PublicKeyRecord|array<string, mixed>>|null>|null $publicKeys
     */
    public function __construct(
        public string $conversationId,
        public SendProblem|string $problem,
        public ?array $memberIds = null,
        public ?array $conversationKeys = null,
        public ?array $publicKeys = null,
        public ?string $senderId = null,
        public ?string $signingKeyVersion = null,
    ) {}
}
