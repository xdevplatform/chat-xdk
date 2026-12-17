<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class MessageTtlChangeParams
{
    public function __construct(
        public string $conversationId,
        public int $ttlMsec,
        public ?string $senderId = null,
        public ?string $signingKeyVersion = null,
    ) {}
}
