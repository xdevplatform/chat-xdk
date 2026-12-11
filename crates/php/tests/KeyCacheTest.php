<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk\Tests;

use XDevPlatform\ChatXdk\AttachmentDescriptor;
use XDevPlatform\ChatXdk\ChatXdkUtilities;
use XDevPlatform\ChatXdk\DecryptEventParams;
use XDevPlatform\ChatXdk\DecryptEventsParams;
use XDevPlatform\ChatXdk\DecryptFileParams;
use XDevPlatform\ChatXdk\EncryptFileParams;
use XDevPlatform\ChatXdk\EncryptMessageParams;
use XDevPlatform\ChatXdk\ErrorKind;
use XDevPlatform\ChatXdk\FileDecryptorParams;
use XDevPlatform\ChatXdk\GroupAvatarChangeParams;
use XDevPlatform\ChatXdk\GroupCreateParams;
use XDevPlatform\ChatXdk\GroupDescriptionChangeParams;
use XDevPlatform\ChatXdk\GroupMembersChangeParams;
use XDevPlatform\ChatXdk\GroupMembersRemoveParams;
use XDevPlatform\ChatXdk\GroupTitleChangeParams;
use XDevPlatform\ChatXdk\InvalidStateException;
use XDevPlatform\ChatXdk\VerificationException;

final class KeyCacheTest extends TestCase
{
    private const AVATAR_URL = 'https://ton.x.com/xchat_media/g900/avatar';

    private function sendVersion(Party $party): string
    {
        return $party->chat->encryptMessage(new EncryptMessageParams(
            conversationId: TestHelper::GROUP,
            text: 'hello',
        ))->conversationKeyVersion;
    }

    private function assertNoCachedKey(Party $party): void
    {
        $err = TestHelper::expectThrows(InvalidStateException::class, fn () => $this->sendVersion($party));
        $this->assertSame(ErrorKind::InvalidState, $err->kind);
        $this->assertStringContainsString("no cached conversation key for '" . TestHelper::GROUP . "'", $err->getMessage());
    }

    private function newerKeyChange(Party $signer, array $members, KeyChange $older): KeyChange
    {
        $change = new KeyChange($signer, $members, TestHelper::GROUP);
        while ((int) $change->version <= (int) $older->version) {
            usleep(1000);
            $change = new KeyChange($signer, $members, TestHelper::GROUP);
        }
        return $change;
    }

    public function testDecryptEventsAndDecryptEventPopulateKeyCacheWhenEnabled(): void
    {
        $admin = new Party('6001', setIdentity: true, cacheKeys: true);
        $member = new Party('6002', setIdentity: true, cacheKeys: true);
        try {
            $kc1 = new KeyChange($admin, [$admin, $member], TestHelper::GROUP);
            $msg1 = TestHelper::sentMessage($admin, TestHelper::GROUP, $kc1, 'first', sequenceId: '1001');

            $member->chat->setSigningKeys([$admin->signingKey()]);
            $batch = $member->chat->decryptEvents(new DecryptEventsParams(events: [$kc1->eventB64, $msg1]));
            $this->assertEmpty($batch->errors);
            $this->assertSame($kc1->version, $this->sendVersion($member));

            $msg2 = TestHelper::sentMessage($admin, TestHelper::GROUP, $kc1, 'second', sequenceId: '1002');
            $ev2 = $member->chat->decryptEvent(new DecryptEventParams(eventB64: $msg2));
            $this->assertSame('Message', $ev2['type']);
            $this->assertSame('second', $ev2['content']['text']);
            $this->assertTrue($ev2['verified']);

            $kc2 = $this->newerKeyChange($admin, [$admin, $member], $kc1);
            $kc2Ev = $member->chat->decryptEvent(new DecryptEventParams(eventB64: $kc2->eventB64));
            $this->assertSame('KeyChange', $kc2Ev['type']);
            $this->assertTrue($kc2Ev['verified']);
            $this->assertSame($kc2->version, $this->sendVersion($member));

            $ev1Again = $member->chat->decryptEvent(new DecryptEventParams(eventB64: $msg1));
            $this->assertSame('first', $ev1Again['content']['text']);

            $member->chat->setCacheKeys(false);
            $this->assertNoCachedKey($member);
        } finally {
            $admin->close();
            $member->close();
        }
    }

    public function testPrepareCallsCacheKeyAndMetadataAndFilesUseIt(): void
    {
        $admin = new Party('6001', setIdentity: true, cacheKeys: true);
        $member = new Party('6002', setIdentity: true, cacheKeys: true);
        $joiner = new Party('6003', setIdentity: true);
        try {
            $both = [$admin->publicKey(), $member->publicKey()];

            $created = $admin->chat->prepareGroupCreate(new GroupCreateParams(
                conversationId: TestHelper::GROUP,
                memberIds: ['6001', '6002'],
                adminIds: ['6001'],
                publicKeys: $both,
            ));
            $this->assertSame($created->conversationKeyVersion, $this->sendVersion($admin));

            $titleRes = $admin->chat->prepareGroupTitleChange(new GroupTitleChangeParams(
                conversationId: TestHelper::GROUP,
                newTitle: 'Cached Title',
            ));
            $this->assertSame($created->conversationKeyVersion, $titleRes->conversationKeyVersion);
            $this->assertSame('Cached Title', $admin->chat->decrypt($titleRes->encryptedValue, (string) $created->conversationKey));

            $descRes = $admin->chat->prepareGroupDescriptionChange(new GroupDescriptionChangeParams(
                conversationId: TestHelper::GROUP,
                newDescription: 'Cached Desc',
            ));
            $this->assertSame($created->conversationKeyVersion, $descRes->conversationKeyVersion);
            $this->assertSame('Cached Desc', $admin->chat->decrypt($descRes->encryptedValue, (string) $created->conversationKey));

            $avatarRes = $admin->chat->prepareGroupAvatarChange(new GroupAvatarChangeParams(
                conversationId: TestHelper::GROUP,
                newAvatarUrl: self::AVATAR_URL,
            ));
            $sig = $avatarRes->actionSignatures[0];
            $expectedPayload = "GroupChangeEvent.GroupAvatarUrlChange,{$sig->messageId},6001," . TestHelper::GROUP . ",{$created->conversationKeyVersion}," . self::AVATAR_URL . ',signature_version=10';
            $this->assertTrue(TestHelper::signs($admin->chat, $sig, $expectedPayload));

            $plaintext = 'cached file bytes';
            $encSize = ChatXdkUtilities::encryptedFileSize(strlen($plaintext));
            $msg = $admin->chat->encryptMessage(new EncryptMessageParams(
                conversationId: TestHelper::GROUP,
                text: 'photo',
                attachments: [
                    AttachmentDescriptor::media(
                        mediaHashKey: 'mhk-cache-1',
                        width: 10,
                        height: 10,
                        filesizeBytes: $encSize,
                        filename: 'pic.png',
                        mediaType: 1,
                    ),
                ],
            ));
            $encrypted = $admin->chat->encryptFile(new EncryptFileParams(
                file: $plaintext,
                eventB64: $msg->eventB64,
                mediaHashKey: 'mhk-cache-1',
            ));
            $decrypted = $admin->chat->decryptFile(new DecryptFileParams(
                encrypted: $encrypted,
                eventB64: $msg->eventB64,
                mediaHashKey: 'mhk-cache-1',
            ));
            $this->assertSame($plaintext, $decrypted);

            $dec = $admin->chat->fileDecryptor(new FileDecryptorParams(
                eventB64: $msg->eventB64,
                mediaHashKey: 'mhk-cache-1',
            ));
            try {
                $streamed = $dec->push($encrypted) . $dec->finish();
            } finally {
                $dec->close();
            }
            $this->assertSame($plaintext, $streamed);

            $added = $admin->chat->prepareGroupMembersChange(new GroupMembersChangeParams(
                conversationId: TestHelper::GROUP,
                newMemberIds: ['6003'],
                currentMemberIds: ['6001', '6002'],
                currentAdminIds: ['6001'],
                currentPendingMemberIds: [],
                publicKeys: [$admin->publicKey(), $member->publicKey(), $joiner->publicKey()],
            ));
            $this->assertSame($added->conversationKeyVersion, $this->sendVersion($admin));

            $removed = $admin->chat->prepareGroupMembersRemove(new GroupMembersRemoveParams(
                conversationId: TestHelper::GROUP,
                userIds: ['6003'],
                publicKeys: $both,
            ));
            $this->assertSame($removed->conversationKeyVersion, $this->sendVersion($admin));
        } finally {
            $admin->close();
            $member->close();
            $joiner->close();
        }
    }

    public function testAddSigningKeysKeepsExistingWhileSetReplaces(): void
    {
        $alice = new Party('6011', setIdentity: true);
        $bob = new Party('6012', setIdentity: true);
        $reader = new Party('6013', setIdentity: true, cacheKeys: true);
        try {
            $kc = new KeyChange($alice, [$alice, $bob, $reader], TestHelper::GROUP);
            $mAlice = TestHelper::sentMessage($alice, TestHelper::GROUP, $kc, 'from alice', sequenceId: '1');
            $mBob = TestHelper::sentMessage($bob, TestHelper::GROUP, $kc, 'from bob', sequenceId: '2');

            $reader->chat->setSigningKeys([$alice->signingKey()]);
            $reader->chat->addSigningKeys([$bob->signingKey()]);

            $batch = $reader->chat->decryptEvents(new DecryptEventsParams(events: [$kc->eventB64, $mAlice, $mBob]));
            $this->assertEmpty($batch->errors);
            $texts = [];
            foreach ($batch->events as $e) {
                if (($e->event['type'] ?? null) === 'Message') {
                    $texts[] = $e->event['content']['text'];
                }
            }
            $this->assertSame(['from alice', 'from bob'], $texts);

            $reader->chat->setSigningKeys([$bob->signingKey()]);
            TestHelper::expectThrows(VerificationException::class, static function () use ($reader, $mAlice): void {
                $reader->chat->decryptEvent(new DecryptEventParams(eventB64: $mAlice));
            });
        } finally {
            $alice->close();
            $bob->close();
            $reader->close();
        }
    }
}
