<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class DecryptEventParams
{
    /**
     * @param array<string, string>|null $conversationKeys Version => raw 32-byte key
     * @param list<SigningKeyEntry>|null $signingKeys
     */
    public function __construct(
        public string $eventB64,
        public ?array $conversationKeys = null,
        public ?array $signingKeys = null,
    ) {}

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'eventB64' => $this->eventB64,
            'conversationKeys' => '[REDACTED]',
            'signingKeys' => $this->signingKeys !== null ? count($this->signingKeys) : null,
        ];
    }
}
