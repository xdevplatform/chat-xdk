<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class MessageDeleteParams
{
    /**
     * @param list<string> $sequenceIds
     */
    public function __construct(
        public string $conversationId,
        public array $sequenceIds,
        public bool $deleteForAll,
        public ?string $senderId = null,
        public ?string $signingKeyVersion = null,
    ) {}
}
