<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk\Tests;

use XDevPlatform\ChatXdk\Chat;
use XDevPlatform\ChatXdk\ConnectedApp;
use XDevPlatform\ChatXdk\PublicKeyInput;
use XDevPlatform\ChatXdk\PublicKeyRecord;
use XDevPlatform\ChatXdk\PublicKeyRegistration;
use XDevPlatform\ChatXdk\SetIdentityParams;
use XDevPlatform\ChatXdk\SigningKeyEntry;

final class Party
{
    public readonly Chat $chat;
    public readonly PublicKeyRegistration $reg;
    public readonly string $keyVersion;

    public function __construct(
        public readonly string $userId,
        string $keyVersion = '1',
        bool $setIdentity = false,
        bool $cacheKeys = false,
        ?string $clientAppId = null,
    ) {
        $this->keyVersion = $keyVersion;
        $this->chat = new Chat();
        $this->reg = $this->chat->generateKeypairs()->publicKey;
        if ($setIdentity) {
            $this->chat->setIdentity(new SetIdentityParams(
                userId: $userId,
                signingKeyVersion: $keyVersion,
                clientAppId: $clientAppId,
            ));
        }
        if ($cacheKeys) {
            $this->chat->setCacheKeys(true);
        }
    }

    /**
     * @param list<ConnectedApp>|null $connectedApps
     */
    public function publicKey(?array $connectedApps = null): PublicKeyInput
    {
        return new PublicKeyInput(
            userId: $this->userId,
            identityPublicKey: $this->reg->publicKey,
            publicKeyVersion: $this->keyVersion,
            connectedApps: $connectedApps,
        );
    }

    /**
     * @param list<ConnectedApp>|null $connectedApps
     */
    public function signingKey(
        ?array $connectedApps = null,
        ?string $connectedAppsVersion = null,
        ?string $connectedAppsBindingSignature = null,
    ): SigningKeyEntry {
        return new SigningKeyEntry(
            userId: $this->userId,
            publicKeyVersion: $this->keyVersion,
            publicKey: $this->reg->signingPublicKey,
            identityPublicKey: $this->reg->publicKey,
            identityPublicKeySignature: $this->reg->identityPublicKeySignature,
            connectedApps: $connectedApps,
            connectedAppsVersion: $connectedAppsVersion,
            connectedAppsBindingSignature: $connectedAppsBindingSignature,
        );
    }

    /**
     * @param list<ConnectedApp>|null $connectedApps
     */
    public function publicKeyRecord(
        ?array $connectedApps = null,
        ?string $connectedAppsVersion = null,
        ?string $connectedAppsBindingSignature = null,
    ): PublicKeyRecord {
        return new PublicKeyRecord(
            publicKeyVersion: $this->keyVersion,
            publicKey: $this->reg->publicKey,
            signingPublicKey: $this->reg->signingPublicKey,
            identityPublicKeySignature: $this->reg->identityPublicKeySignature,
            connectedApps: $connectedApps,
            connectedAppsVersion: $connectedAppsVersion,
            connectedAppsBindingSignature: $connectedAppsBindingSignature,
        );
    }

    public function asConnectedApp(string $clientAppId): ConnectedApp
    {
        return new ConnectedApp(
            clientAppId: $clientAppId,
            ownerId: $this->userId,
            publicKey: $this->reg->publicKey,
            publicKeyVersion: $this->keyVersion,
            signingPublicKey: $this->reg->signingPublicKey,
            identityPublicKeySignature: $this->reg->identityPublicKeySignature,
        );
    }

    public function close(): void
    {
        $this->chat->close();
    }
}
