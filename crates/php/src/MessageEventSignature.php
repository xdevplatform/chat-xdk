<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class MessageEventSignature implements \JsonSerializable
{
    public function __construct(
        public readonly string $signature = '',
        public readonly string $signatureVersion = '',
        public readonly string $publicKeyVersion = '',
        public readonly string $signingPublicKey = '',
        public readonly ?ThirdPartyAppSignature $thirdPartyAppSignature = null,
    ) {}

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        $rawApp = $data['third_party_app_signature'] ?? null;
        return new self(
            signature: (string) ($data['signature'] ?? ''),
            signatureVersion: (string) ($data['signature_version'] ?? ''),
            publicKeyVersion: (string) ($data['public_key_version'] ?? ''),
            signingPublicKey: (string) ($data['signing_public_key'] ?? ''),
            thirdPartyAppSignature: is_array($rawApp) ? ThirdPartyAppSignature::fromArray($rawApp) : null,
        );
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        $out = [];
        if ($this->signature !== '') {
            $out['signature'] = $this->signature;
        }
        if ($this->signatureVersion !== '') {
            $out['signature_version'] = $this->signatureVersion;
        }
        if ($this->publicKeyVersion !== '') {
            $out['public_key_version'] = $this->publicKeyVersion;
        }
        if ($this->signingPublicKey !== '') {
            $out['signing_public_key'] = $this->signingPublicKey;
        }
        if ($this->thirdPartyAppSignature !== null) {
            $out['third_party_app_signature'] = $this->thirdPartyAppSignature->toArray();
        }
        return $out;
    }

    /**
     * @return array<string, mixed>
     */
    public function jsonSerialize(): array
    {
        return $this->toArray();
    }
}
