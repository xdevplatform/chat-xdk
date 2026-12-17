<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class GroupLeaveParams
{
    public function __construct(
        public string $conversationId,
        public ?string $promoteAdminId = null,
        public ?string $conversationKeyVersion = null,
        public ?string $senderId = null,
        public ?string $signingKeyVersion = null,
    ) {}
}
