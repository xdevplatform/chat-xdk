<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class GroupCreateParams
{
    /**
     * @param list<string> $memberIds
     * @param list<string> $adminIds
     * @param list<PublicKeyInput>|null $publicKeys
     */
    public function __construct(
        public string $conversationId,
        public array $memberIds,
        public array $adminIds,
        public ?array $publicKeys = null,
        public ?string $senderId = null,
        public ?string $signingKeyVersion = null,
        public ?string $title = null,
        public ?int $ttlMsec = null,
    ) {}
}
