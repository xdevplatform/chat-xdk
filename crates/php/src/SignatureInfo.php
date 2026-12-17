<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class SignatureInfo implements \JsonSerializable
{
    public function __construct(
        public readonly string $publicKeyVersion,
        public readonly string $signatureVersion,
    ) {}

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        return new self(
            publicKeyVersion: (string) ($data['public_key_version'] ?? ''),
            signatureVersion: (string) ($data['signature_version'] ?? ''),
        );
    }

    /**
     * @return array<string, string>
     */
    public function toArray(): array
    {
        return [
            'public_key_version' => $this->publicKeyVersion,
            'signature_version' => $this->signatureVersion,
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
