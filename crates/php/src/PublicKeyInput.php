<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class PublicKeyInput implements \JsonSerializable
{
    /**
     * @param list<ConnectedApp|array<string, mixed>>|null $connectedApps
     */
    public function __construct(
        public string $userId,
        public string $identityPublicKey,
        public string $publicKeyVersion,
        public ?array $connectedApps = null,
    ) {}

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        $out = [
            'user_id' => $this->userId,
            'identity_public_key' => $this->identityPublicKey,
            'public_key_version' => $this->publicKeyVersion,
        ];
        if ($this->connectedApps !== null) {
            $out['connected_apps'] = array_map(
                static fn (ConnectedApp|array $a): array => $a instanceof ConnectedApp ? $a->toArray() : $a,
                $this->connectedApps,
            );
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
