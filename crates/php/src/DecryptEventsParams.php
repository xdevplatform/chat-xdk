<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class DecryptEventsParams
{
    /**
     * @param list<string> $events
     * @param list<SigningKeyEntry>|null $signingKeys
     */
    public function __construct(
        public array $events,
        public ?array $signingKeys = null,
    ) {}
}
