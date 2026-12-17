<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class EncryptFileWithKeyParams
{
    public function __construct(
        public string $file,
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
