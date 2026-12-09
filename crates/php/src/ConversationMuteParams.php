<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class ConversationMuteParams
{
    public function __construct(
        public string $conversationId,
        public bool $muted,
        public ?string $senderId = null,
        public ?string $signingKeyVersion = null,
    ) {}
}
