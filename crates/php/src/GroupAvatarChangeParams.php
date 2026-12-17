<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class GroupAvatarChangeParams
{
    public function __construct(
        public string $conversationId,
        public string $newAvatarUrl,
        public ?string $conversationKeyVersion = null,
        public ?string $senderId = null,
        public ?string $signingKeyVersion = null,
    ) {}
}
