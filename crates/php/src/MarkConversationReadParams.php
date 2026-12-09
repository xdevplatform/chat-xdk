<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class MarkConversationReadParams
{
    public function __construct(
        public string $conversationId,
        public string $seenUntilSequenceId,
        public ?int $seenAtMsec = null,
        public ?string $senderId = null,
        public ?string $signingKeyVersion = null,
    ) {}
}
