<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class PublicKeyRecord implements \JsonSerializable
{
    /**
     * @param list<ConnectedApp|array<string, mixed>>|null $connectedApps
     */
    public function __construct(
        public string $publicKeyVersion = '',
        public string $publicKey = '',
        public string $signingPublicKey = '',
        public string $identityPublicKeySignature = '',
        public ?array $connectedApps = null,
        public ?string $connectedAppsVersion = null,
        public ?string $connectedAppsBindingSignature = null,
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
            return null;
        };

        $ver = $lookup('public_key_version', 'publicKeyVersion');
        $rawApps = $lookup('connected_apps', 'connectedApps');
        $apps = null;
        if (is_array($rawApps)) {
            $apps = array_map(
                static fn (mixed $a): ConnectedApp => ConnectedApp::fromArray($a),
                $rawApps,
            );
        }
        $appsVer = $lookup('connected_apps_version', 'connectedAppsVersion');
        $appsSig = $lookup('connected_apps_binding_signature', 'connectedAppsBindingSignature');

        return new self(
            publicKeyVersion: $ver === null ? '' : (string) $ver,
            publicKey: (string) ($lookup('public_key', 'publicKey') ?? ''),
            signingPublicKey: (string) ($lookup('signing_public_key', 'signingPublicKey') ?? ''),
            identityPublicKeySignature: (string) ($lookup('identity_public_key_signature', 'identityPublicKeySignature') ?? ''),
            connectedApps: $apps,
            connectedAppsVersion: $appsVer === null ? null : (string) $appsVer,
            connectedAppsBindingSignature: $appsSig === null ? null : (string) $appsSig,
        );
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        $out = [
            'public_key_version' => $this->publicKeyVersion,
            'public_key' => $this->publicKey,
            'signing_public_key' => $this->signingPublicKey,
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
