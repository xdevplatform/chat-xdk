<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class PublicKeys implements \JsonSerializable
{
    public function __construct(
        public readonly string $identity,
        public readonly string $signing,
    ) {}

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        return new self(
            identity: (string) ($data['identity'] ?? ''),
            signing: (string) ($data['signing'] ?? ''),
        );
    }

    /**
     * @return array<string, string>
     */
    public function toArray(): array
    {
        return [
            'identity' => $this->identity,
            'signing' => $this->signing,
        ];
    }

    /**
     * @return array<string, string>
     */
    public function jsonSerialize(): array
    {
        return $this->toArray();
    }
}
