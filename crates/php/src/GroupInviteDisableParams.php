<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class GroupInviteDisableParams
{
    public function __construct(
        public string $conversationId,
        public ?string $disabledBy = null,
        public ?string $senderId = null,
        public ?string $signingKeyVersion = null,
    ) {}
}
