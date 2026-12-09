<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class ConversationDeleteParams
{
    public function __construct(
        public string $conversationId,
        public ?string $senderId = null,
        public ?string $signingKeyVersion = null,
    ) {}
}
