<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class GroupMembersChangeParams
{
    /**
     * @param list<string> $newMemberIds
     * @param list<string> $currentMemberIds
     * @param list<string> $currentAdminIds
     * @param list<string> $currentPendingMemberIds
     * @param list<PublicKeyInput>|null $publicKeys
     */
    public function __construct(
        public string $conversationId,
        public array $newMemberIds,
        public array $currentMemberIds,
        public array $currentAdminIds,
        public array $currentPendingMemberIds,
        public ?array $publicKeys = null,
        public ?string $senderId = null,
        public ?string $signingKeyVersion = null,
        public ?string $currentTitle = null,
        public ?string $currentAvatarUrl = null,
        public ?string $currentDescription = null,
        public ?int $currentTtlMsec = null,
        public ?bool $currentScreenCaptureBlockingEnabled = null,
    ) {}
}
