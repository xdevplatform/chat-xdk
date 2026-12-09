<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class ConversationKeyChangeParams
{
    /**
     * @param list<PublicKeyInput>|null $publicKeys
     * @param list<string>|null $memberIds
     */
    public function __construct(
        public ?array $publicKeys = null,
        public ?string $senderId = null,
        public ?string $signingKeyVersion = null,
        public ?string $conversationId = null,
        public ?array $memberIds = null,
    ) {}
}
