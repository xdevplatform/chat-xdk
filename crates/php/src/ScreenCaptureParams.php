<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class ScreenCaptureParams
{
    public function __construct(
        public string $conversationId,
        public ScreenCaptureChange|string $change,
        public ?string $senderId = null,
        public ?string $signingKeyVersion = null,
    ) {}
}
