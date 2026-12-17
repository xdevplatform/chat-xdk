<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class ThirdPartyAppSignature implements \JsonSerializable
{
    public function __construct(
        public readonly string $signature,
        public readonly string $publicKeyVersion,
        public readonly string $signatureVersion,
        public readonly ?string $clientApplicationId = null,
        public readonly ?string $ownerUserId = null,
    ) {}

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        return new self(
            signature: (string) ($data['signature'] ?? ''),
            publicKeyVersion: (string) ($data['public_key_version'] ?? ''),
            signatureVersion: (string) ($data['signature_version'] ?? ''),
            clientApplicationId: isset($data['client_application_id']) ? (string) $data['client_application_id'] : null,
            ownerUserId: isset($data['owner_user_id']) ? (string) $data['owner_user_id'] : null,
        );
    }

    /**
     * @return array<string, string>
     */
    public function toArray(): array
    {
        $out = [
            'signature' => $this->signature,
            'public_key_version' => $this->publicKeyVersion,
            'signature_version' => $this->signatureVersion,
        ];
        if ($this->clientApplicationId !== null) {
            $out['client_application_id'] = $this->clientApplicationId;
        }
        if ($this->ownerUserId !== null) {
            $out['owner_user_id'] = $this->ownerUserId;
        }
        return $out;
    }

    /**
     * @return array<string, string>
     */
    public function jsonSerialize(): array
    {
        return $this->toArray();
    }
}
