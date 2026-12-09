<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class GroupMembersRemoveParams
{
    /**
     * @param list<string> $userIds
     * @param list<PublicKeyInput>|null $publicKeys
     * @param list<string>|null $remainingMemberIds
     */
    public function __construct(
        public string $conversationId,
        public array $userIds,
        public ?array $publicKeys = null,
        public ?array $remainingMemberIds = null,
        public ?string $title = null,
        public ?string $description = null,
        public ?string $senderId = null,
        public ?string $signingKeyVersion = null,
    ) {}
}
