<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class SetIdentityParams
{
    public function __construct(
        public string $userId,
        public string $signingKeyVersion,
        public ?string $clientAppId = null,
    ) {}
}
