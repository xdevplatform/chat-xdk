<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class MissingSigningKey implements \JsonSerializable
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

    /**
     * @return array{user_id: string, public_key_version: string}
     */
    public function toArray(): array
    {
        return [
            'user_id' => $this->userId,
            'public_key_version' => $this->publicKeyVersion,
        ];
    }

    /**
     * @return array{user_id: string, public_key_version: string}
     */
    public function jsonSerialize(): array
    {
        return $this->toArray();
    }
}
