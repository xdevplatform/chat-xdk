<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class GroupInviteEnableParams
{
    public function __construct(
        public string $conversationId,
        public string $inviteUrl,
        public ?int $expiresAtMsec = null,
        public ?string $affiliateId = null,
        public ?string $senderId = null,
        public ?string $signingKeyVersion = null,
    ) {}
}
