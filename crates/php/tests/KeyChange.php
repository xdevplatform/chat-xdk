<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk\Tests;

use XDevPlatform\ChatXdk\ConversationKeyChangeParams;
use XDevPlatform\ChatXdk\PreparedConversationChange;
use XDevPlatform\ChatXdk\PublicKeyInput;

final class KeyChange
{
    public readonly PreparedConversationChange $prepared;
    public readonly string $version;
    public readonly string $key;
    public readonly string $eventB64;

    /**
     * @param list<Party> $members
     * @param list<PublicKeyInput>|null $publicKeysOverride
     */
    public function __construct(
        Party $signer,
        array $members,
        string $conversationId,
        string $sequenceId = '2100000000000000000',
        ?array $publicKeysOverride = null,
    ) {
        $pks = $publicKeysOverride ?? array_map(static fn (Party $m): PublicKeyInput => $m->publicKey(), $members);
        $this->prepared = $signer->chat->prepareConversationKeyChange(new ConversationKeyChangeParams(
            publicKeys: $pks,
            senderId: $signer->userId,
            signingKeyVersion: $signer->keyVersion,
            conversationId: $conversationId,
        ));
        $this->version = $this->prepared->conversationKeyVersion;
        $this->key = (string) $this->prepared->conversationKey;
        $this->eventB64 = TestHelper::deliverAction(
            $this->prepared->actionSignatures[0],
            $signer->userId,
            $this->prepared->conversationId,
            $sequenceId,
        );
    }
}
