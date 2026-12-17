<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class ConnectedApp implements \JsonSerializable
{
    public function __construct(
        public string $clientAppId = '',
        public string $ownerId = '',
        public string $publicKey = '',
        public string $publicKeyVersion = '',
        public string $signingPublicKey = '',
        public string $identityPublicKeySignature = '',
    ) {}

    /**
     * @param self|array<string, mixed> $data
     */
    public static function fromArray(self|array $data): self
    {
        if ($data instanceof self) {
            return $data;
        }

        $lookup = static function (string $snake, string $camel) use ($data): mixed {
            if (array_key_exists($snake, $data)) {
                return $data[$snake];
            }
            if (array_key_exists($camel, $data)) {
                return $data[$camel];
            }
            return '';
        };

        return new self(
            clientAppId: (string) ($lookup('client_app_id', 'clientAppId') ?? ''),
            ownerId: (string) ($lookup('owner_id', 'ownerId') ?? ''),
            publicKey: (string) ($lookup('public_key', 'publicKey') ?? ''),
            publicKeyVersion: (string) ($lookup('public_key_version', 'publicKeyVersion') ?? ''),
            signingPublicKey: (string) ($lookup('signing_public_key', 'signingPublicKey') ?? ''),
            identityPublicKeySignature: (string) ($lookup('identity_public_key_signature', 'identityPublicKeySignature') ?? ''),
        );
    }

    /**
     * @return array<string, string>
     */
    public function toArray(): array
    {
        return [
            'client_app_id' => $this->clientAppId,
            'owner_id' => $this->ownerId,
            'public_key' => $this->publicKey,
            'public_key_version' => $this->publicKeyVersion,
            'signing_public_key' => $this->signingPublicKey,
            'identity_public_key_signature' => $this->identityPublicKeySignature,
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
