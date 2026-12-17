<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class DecryptFileWithKeyParams
{
    public function __construct(
        public string $encrypted,
        public string $key,
    ) {}

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return ['key' => '[REDACTED]'];
    }
}
