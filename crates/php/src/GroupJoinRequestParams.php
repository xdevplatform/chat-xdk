<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class GroupJoinRequestParams
{
    public function __construct(
        public string $conversationId,
        public ?string $requestingUserId = null,
        public ?string $token = null,
        public ?string $senderId = null,
        public ?string $signingKeyVersion = null,
    ) {}
}
