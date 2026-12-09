<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk\Tests;

use XDevPlatform\ChatXdk\ConnectedApp;
use XDevPlatform\ChatXdk\ConversationKeyRecord;
use XDevPlatform\ChatXdk\DecryptEventsParams;
use XDevPlatform\ChatXdk\EncryptMessageParams;
use XDevPlatform\ChatXdk\PublicKeyRecord;
use XDevPlatform\ChatXdk\RecoverSendParams;
use XDevPlatform\ChatXdk\SendProblem;
use XDevPlatform\ChatXdk\SendRecoveryAction;

final class ConversationKeysTest extends TestCase
{
    public function testResolveConversationKeysAndRecoverSend(): void
    {
        $alice = new Party('9001', setIdentity: true);
        $bob = new Party('9002', setIdentity: true);
        try {
            $kc1 = new KeyChange($bob, [$alice, $bob], '9001:9002', '2100000000000000000');
            usleep(10_000);
            $kc2 = new KeyChange($bob, [$alice, $bob], '9001:9002', '2100000000000000010');

            $rec1 = new ConversationKeyRecord($kc1->version, '9001:9002', $kc1->eventB64);
            $rec2 = new ConversationKeyRecord($kc2->version, '9001:9002', $kc2->eventB64);

            $directory = [
                '9001' => [$alice->publicKeyRecord()],
                '9002' => [$bob->publicKeyRecord()],
            ];
            $latest = $rec1;
            $asked = [];

            $alice->chat->setResolvePublicKeys(static fn (array $ids): array => array_intersect_key($directory, array_flip($ids)));
            $alice->chat->setResolveConversationKeys(static function (string $convId, array $versions) use (&$asked, &$latest): array {
                $asked[] = [$convId, $versions];
                return $convId === '9001-9002' ? [$latest] : [];
            });

            // Cold-cache send resolves key using REST ID "9001-9002".
            $sent = $alice->chat->encryptMessage(new EncryptMessageParams('9001:9002', 'cold cache send'));
            $this->assertSame($kc1->version, $sent->conversationKeyVersion);
            $this->assertSame([['9001-9002', []]], $asked);

            // Bob decrypts via his conversation-keys resolver too.
            $bob->chat->setResolvePublicKeys(static fn (array $ids): array => array_intersect_key($directory, array_flip($ids)));
            $bob->chat->setResolveConversationKeys(static fn (string $c, array $v): array => $c === '9001-9002' ? [$rec1] : []);
            $batch = $bob->chat->decryptEvents(new DecryptEventsParams([TestHelper::deliverEvent($sent->eventB64, '2100000000000000001')]));
            $this->assertEmpty($batch->errors);
            $this->assertSame('cold cache send', $batch->events[0]->event['content']['text']);

            // Recover from conversation_key_out_of_date fetches newer key and returns Reencrypt.
            $asked = [];
            $latest = $rec2;
            $recovery = $alice->chat->recoverSend(new RecoverSendParams(
                conversationId: '9001:9002',
                problem: SendProblem::ConversationKeyOutOfDate,
            ));
            $this->assertSame(SendRecoveryAction::Reencrypt, $recovery->action);
            $this->assertSame($kc2->version, $recovery->conversationKeyVersion);
            $this->assertNull($recovery->keyChange);
            $this->assertSame([['9001-9002', []]], $asked);

            // Recover from recipient_key_changed rotates key and returns RotateKey with PreparedConversationChange.
            $rot = $alice->chat->recoverSend(new RecoverSendParams(
                conversationId: '9001:9002',
                problem: SendProblem::RecipientKeyChanged,
            ));
            $this->assertSame(SendRecoveryAction::RotateKey, $rot->action);
            $this->assertNotNull($rot->keyChange);
            $this->assertSame($rot->conversationKeyVersion, $rot->keyChange->conversationKeyVersion);

            // Recover from connected_app_keys_changed refreshes same public_key_version with a newly added connected app.
            $appOwner = new Party('9200', setIdentity: true);
            try {
                $appRec = $appOwner->publicKeyRecord();
                $bobRec = $bob->publicKeyRecord();
                $directory['9002'] = [
                    new PublicKeyRecord(
                        publicKeyVersion: $bobRec->publicKeyVersion,
                        publicKey: $bobRec->publicKey,
                        signingPublicKey: $bobRec->signingPublicKey,
                        identityPublicKeySignature: $bobRec->identityPublicKeySignature,
                        connectedApps: [
                            new ConnectedApp(
                                clientAppId: 'app-recover',
                                ownerId: $appOwner->userId,
                                publicKeyVersion: $appRec->publicKeyVersion,
                                publicKey: $appRec->publicKey,
                                signingPublicKey: $appRec->signingPublicKey,
                                identityPublicKeySignature: $appRec->identityPublicKeySignature,
                            ),
                        ],
                    ),
                ];
                $appRot = $alice->chat->recoverSend(new RecoverSendParams(
                    conversationId: '9001:9002',
                    problem: SendProblem::ConnectedAppKeysChanged,
                ));
                $this->assertSame(SendRecoveryAction::RotateKey, $appRot->action);
                $this->assertNotNull($appRot->keyChange);
                $this->assertCount(1, $appRot->keyChange->connectedAppConversationKeys);
                $this->assertSame($appOwner->userId, $appRot->keyChange->connectedAppConversationKeys[0]->userId);
                $unwrapped = $appOwner->chat->decryptConversationKey(
                    $appRot->keyChange->connectedAppConversationKeys[0]->encryptedConversationKey
                );
                $this->assertSame($appRot->keyChange->conversationKey, $unwrapped);
            } finally {
                $appOwner->close();
            }
        } finally {
            $alice->close();
            $bob->close();
        }
    }

    public function testAddConversationKeysDirectly(): void
    {
        $alice = new Party('9011', setIdentity: true, cacheKeys: true);
        $bob = new Party('9012', setIdentity: true, cacheKeys: true);
        try {
            $kc = new KeyChange($alice, [$alice, $bob], '9011:9012');
            $bob->chat->addPublicKeys(['9011' => [$alice->publicKeyRecord()]]);
            $bob->chat->addConversationKeys([new ConversationKeyRecord($kc->version, '9011:9012', $kc->eventB64)]);

            $sent = $bob->chat->encryptMessage(new EncryptMessageParams('9011:9012', 'using direct addConversationKeys'));
            $this->assertSame($kc->version, $sent->conversationKeyVersion);
        } finally {
            $alice->close();
            $bob->close();
        }
    }
}
