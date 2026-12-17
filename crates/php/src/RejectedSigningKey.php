<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class RejectedSigningKey
{
    public function __construct(
        public readonly string $userId,
        public readonly string $publicKeyVersion,
    ) {}

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        return new self(
            userId: (string) ($data['user_id'] ?? ''),
            publicKeyVersion: (string) ($data['public_key_version'] ?? ''),
        );
    }
}
