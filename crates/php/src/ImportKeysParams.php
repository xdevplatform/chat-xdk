<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class ImportKeysParams
{
    public function __construct(
        public string $keys,
        public ?string $signingKeyVersion = null,
    ) {}

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'keys' => '[REDACTED]',
            'signingKeyVersion' => $this->signingKeyVersion,
        ];
    }
}
