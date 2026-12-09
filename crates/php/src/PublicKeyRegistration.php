<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class PublicKeyRegistration implements \JsonSerializable
{
    public function __construct(
        public readonly string $identityPublicKeySignature,
        public readonly string $publicKey,
        public readonly string $registrationMethod,
        public readonly string $signingPublicKey,
        public readonly ?string $publicKeyFingerprint = null,
        public readonly ?string $signingPublicKeySignature = null,
    ) {}

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        return new self(
            identityPublicKeySignature: (string) ($data['identity_public_key_signature'] ?? ''),
            publicKey: (string) ($data['public_key'] ?? ''),
            registrationMethod: (string) ($data['registration_method'] ?? ''),
            signingPublicKey: (string) ($data['signing_public_key'] ?? ''),
            publicKeyFingerprint: isset($data['public_key_fingerprint']) ? (string) $data['public_key_fingerprint'] : null,
            signingPublicKeySignature: isset($data['signing_public_key_signature']) ? (string) $data['signing_public_key_signature'] : null,
        );
    }

    /**
     * @return array<string, string>
     */
    public function toArray(): array
    {
        $out = [
            'identity_public_key_signature' => $this->identityPublicKeySignature,
            'public_key' => $this->publicKey,
            'registration_method' => $this->registrationMethod,
            'signing_public_key' => $this->signingPublicKey,
        ];
        if ($this->publicKeyFingerprint !== null) {
            $out['public_key_fingerprint'] = $this->publicKeyFingerprint;
        }
        if ($this->signingPublicKeySignature !== null) {
            $out['signing_public_key_signature'] = $this->signingPublicKeySignature;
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
