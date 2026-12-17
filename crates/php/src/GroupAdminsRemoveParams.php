<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class GroupAdminsRemoveParams
{
    /**
     * @param list<string> $userIds
     */
    public function __construct(
        public string $conversationId,
        public array $userIds,
        public ?string $senderId = null,
        public ?string $signingKeyVersion = null,
    ) {}
}
