<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class SigningKeyEntry implements \JsonSerializable
{
    /**
     * @param list<ConnectedApp|array<string, mixed>>|null $connectedApps
     */
    public function __construct(
        public string $userId,
        public string $publicKeyVersion,
        public string $publicKey,
        public string $identityPublicKey,
        public string $identityPublicKeySignature,
        public ?array $connectedApps = null,
        public ?string $connectedAppsVersion = null,
        public ?string $connectedAppsBindingSignature = null,
    ) {}

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        $out = [
            'user_id' => $this->userId,
            'public_key_version' => $this->publicKeyVersion,
            'public_key' => $this->publicKey,
            'identity_public_key' => $this->identityPublicKey,
            'identity_public_key_signature' => $this->identityPublicKeySignature,
        ];
        if ($this->connectedApps !== null) {
            $out['connected_apps'] = array_map(
                static fn (ConnectedApp|array $a): array => $a instanceof ConnectedApp ? $a->toArray() : $a,
                $this->connectedApps,
            );
        }
        if ($this->connectedAppsVersion !== null) {
            $out['connected_apps_version'] = $this->connectedAppsVersion;
        }
        if ($this->connectedAppsBindingSignature !== null) {
            $out['connected_apps_binding_signature'] = $this->connectedAppsBindingSignature;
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
