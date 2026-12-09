<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class PublicKeyRegistrationPayload implements \JsonSerializable
{
    public function __construct(
        public readonly PublicKeyRegistration $publicKey,
    ) {}

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        $pk = isset($data['public_key']) && is_array($data['public_key']) ? $data['public_key'] : [];
        return new self(publicKey: PublicKeyRegistration::fromArray($pk));
    }

    /**
     * @return array{public_key: array<string, string>}
     */
    public function toArray(): array
    {
        return ['public_key' => $this->publicKey->toArray()];
    }

    /**
     * @return array{public_key: array<string, string>}
     */
    public function jsonSerialize(): array
    {
        return $this->toArray();
    }
}
