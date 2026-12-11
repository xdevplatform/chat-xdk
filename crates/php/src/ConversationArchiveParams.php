<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class ConversationArchiveParams
{
    public function __construct(
        public string $conversationId,
        public bool $archived,
        public ?string $senderId = null,
        public ?string $signingKeyVersion = null,
    ) {}
}
