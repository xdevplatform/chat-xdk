<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk\Tests;

use XDevPlatform\ChatXdk\AttachmentDescriptor;
use XDevPlatform\ChatXdk\CallToAction;
use XDevPlatform\ChatXdk\Chat;
use XDevPlatform\ChatXdk\ChatXdkUtilities;
use XDevPlatform\ChatXdk\ConversationArchiveParams;
use XDevPlatform\ChatXdk\ConversationDeleteParams;
use XDevPlatform\ChatXdk\ConversationKeyChangeParams;
use XDevPlatform\ChatXdk\ConversationMuteParams;
use XDevPlatform\ChatXdk\DecryptEventParams;
use XDevPlatform\ChatXdk\DecryptEventsParams;
use XDevPlatform\ChatXdk\DecryptFileParams;
use XDevPlatform\ChatXdk\DecryptFileWithKeyParams;
use XDevPlatform\ChatXdk\DecryptionException;
use XDevPlatform\ChatXdk\EncryptEditParams;
use XDevPlatform\ChatXdk\EncryptFileParams;
use XDevPlatform\ChatXdk\EncryptFileWithKeyParams;
use XDevPlatform\ChatXdk\EncryptForwardParams;
use XDevPlatform\ChatXdk\EncryptMessageParams;
use XDevPlatform\ChatXdk\EncryptReactionParams;
use XDevPlatform\ChatXdk\EncryptReplyParams;
use XDevPlatform\ChatXdk\EntityDescriptor;
use XDevPlatform\ChatXdk\ErrorKind;
use XDevPlatform\ChatXdk\FileDecryptorParams;
use XDevPlatform\ChatXdk\FileEncryptorParams;
use XDevPlatform\ChatXdk\GroupAdminsAddParams;
use XDevPlatform\ChatXdk\GroupAdminsRemoveParams;
use XDevPlatform\ChatXdk\GroupAvatarChangeParams;
use XDevPlatform\ChatXdk\GroupCreateParams;
use XDevPlatform\ChatXdk\GroupDescriptionChangeParams;
use XDevPlatform\ChatXdk\GroupInviteDisableParams;
use XDevPlatform\ChatXdk\GroupInviteEnableParams;
use XDevPlatform\ChatXdk\GroupJoinRejectParams;
use XDevPlatform\ChatXdk\GroupJoinRequestParams;
use XDevPlatform\ChatXdk\GroupLeaveParams;
use XDevPlatform\ChatXdk\GroupMembersChangeParams;
use XDevPlatform\ChatXdk\GroupMembersRemoveParams;
use XDevPlatform\ChatXdk\GroupTitleChangeParams;
use XDevPlatform\ChatXdk\ImportKeysParams;
use XDevPlatform\ChatXdk\InvalidInputException;
use XDevPlatform\ChatXdk\InvalidStateException;
use XDevPlatform\ChatXdk\MarkConversationReadParams;
use XDevPlatform\ChatXdk\MessageDeleteParams;
use XDevPlatform\ChatXdk\MessageTtlChangeParams;
use XDevPlatform\ChatXdk\MessageTtlRemoveParams;
use XDevPlatform\ChatXdk\QuickReply;
use XDevPlatform\ChatXdk\QuickReplyOption;
use XDevPlatform\ChatXdk\QuickReplyOptionsRequest;
use XDevPlatform\ChatXdk\QuickReplyOptionsResponse;
use XDevPlatform\ChatXdk\ScreenCaptureChange;
use XDevPlatform\ChatXdk\ScreenCaptureParams;
use XDevPlatform\ChatXdk\SetIdentityParams;
use XDevPlatform\ChatXdk\UrlAttachmentImageDescriptor;
use XDevPlatform\ChatXdk\VerificationException;

final class ChatTest extends TestCase
{
    public function testSdkVectorsCrossBindingDeterminism(): void
    {
        $vectors = TestHelper::loadVectors();
        $chat = new Chat();
        try {
            $keys = ChatXdkUtilities::base64ToBytes($vectors['private_keys_concat_b64']);
            $chat->importKeys(new ImportKeysParams(keys: $keys, signingKeyVersion: $vectors['event_recipient_key_version']));
            $this->assertTrue($chat->isUnlocked());
            $this->assertTrue($chat->hasIdentityKey());

            $pks = $chat->getPublicKeys();
            $this->assertSame($vectors['identity_public_b64'], $pks->identity);
            $this->assertSame($vectors['signing_public_b64'], $pks->signing);
            $this->assertTrue($chat->matchesRegisteredKey($pks->identity));
            $this->assertTrue($chat->verifyKeyBinding(
                $vectors['identity_public_b64'],
                $vectors['signing_public_b64'],
                $vectors['identity_public_key_signature_b64'],
            ));
            $this->assertTrue($chat->verify(
                $vectors['signing_public_b64'],
                ChatXdkUtilities::base64ToBytes($vectors['signature_b64']),
                $vectors['message_utf8'],
            ));
            $this->assertSame($keys, $chat->exportKeys());

            // Decrypt v0 message, v1 message-key message, and media fixtures from sdk_vectors.json.
            $senderSigningKey = new \XDevPlatform\ChatXdk\SigningKeyEntry(
                userId: $vectors['event_sender_id'],
                publicKeyVersion: $vectors['event_signing_key_version'],
                publicKey: $vectors['signing_public_b64'],
                identityPublicKey: $vectors['identity_public_b64'],
                identityPublicKeySignature: $vectors['identity_public_key_signature_b64'],
            );
            $batch = $chat->decryptEvents(new DecryptEventsParams(
                events: [
                    $vectors['event_key_change_b64'],
                    $vectors['event_message_b64'],
                    $vectors['event_unencrypted_before_encryption_b64'],
                ],
                signingKeys: [$senderSigningKey],
            ));
            $this->assertEmpty($batch->errors);
            $this->assertSame($vectors['event_message_text'], $batch->events[1]->event['content']['text']);
            $this->assertTrue($batch->events[1]->event['verified']);
            $this->assertSame($vectors['event_unencrypted_before_encryption_text'], $batch->events[2]->event['content']['text']);
            $this->assertFalse($batch->events[2]->event['verified']);

            // Media attachment decryption from fixture (v1 message-key media).
            $mk = ChatXdkUtilities::hexToBytes($vectors['message_key_conversation_key_hex']);
            $decMedia = $chat->decryptFile(new DecryptFileParams(
                encrypted: ChatXdkUtilities::base64ToBytes($vectors['media_first_encrypted_b64']),
                eventB64: $vectors['event_message_key_b64'],
                mediaHashKey: $vectors['media_first_hash_key'],
                conversationKeys: [$vectors['message_key_conversation_key_version'] => $mk],
            ));
            $this->assertSame(ChatXdkUtilities::base64ToBytes($vectors['media_first_plaintext_b64']), $decMedia);

            // Group removal re-encryption drop check.
            $remBatch = $chat->decryptEvents(new DecryptEventsParams(
                events: $vectors['event_group_removal_flow_b64'],
                signingKeys: [$senderSigningKey],
            ));
            foreach ($vectors['event_group_removal_dropped_indices'] as $droppedIdx) {
                $this->assertArrayHasKey((string) $droppedIdx, $remBatch->errors);
            }
        } finally {
            $chat->close();
        }
    }

    public function testKeyLifecycleErrorsAndRedaction(): void
    {
        $chat = new Chat();
        try {
            $this->assertFalse($chat->isUnlocked());
            $this->assertFalse($chat->hasIdentityKey());

            // No Juicebox config fails with InvalidStateException matching the shared wording.
            $err = TestHelper::expectThrows(InvalidStateException::class, static fn () => $chat->unlock('2580'));
            $this->assertSame(ErrorKind::InvalidState, $err->kind);
            $this->assertStringContainsString('no Juicebox config', $err->getMessage());

            // Empty Juicebox config is rejected.
            $errEmpty = TestHelper::expectThrows(InvalidStateException::class, static fn () => new Chat('   '));
            $this->assertSame(ErrorKind::InvalidState, $errEmpty->kind);

            // Generate, export 64B, lock, import 32B identity-only, import 64B full.
            $reg = $chat->generateKeypairs();
            $this->assertTrue($chat->isUnlocked());
            $this->assertTrue($chat->hasIdentityKey());
            $this->assertTrue($chat->verifyKeyBinding(
                $reg->publicKey->publicKey,
                $reg->publicKey->signingPublicKey,
                $reg->publicKey->identityPublicKeySignature,
            ));

            $blob64 = $chat->exportKeys();
            $this->assertSame(64, strlen($blob64));

            $chat->lock();
            $this->assertFalse($chat->isUnlocked());
            $this->assertFalse($chat->hasIdentityKey());

            $chat->importKeys(new ImportKeysParams(keys: substr($blob64, 0, 32)));
            $this->assertTrue($chat->hasIdentityKey());
            $this->assertFalse($chat->isUnlocked());
            $this->assertSame(32, strlen($chat->exportKeys()));

            $importParams = new ImportKeysParams(keys: $blob64, signingKeyVersion: '7');
            $this->assertSame('[REDACTED]', $importParams->__debugInfo()['keys']);
            $chat->importKeys($importParams);
            $this->assertTrue($chat->isUnlocked());

            $sig = $chat->sign('application-data');
            $this->assertSame(64, strlen($sig));
            $this->assertTrue($chat->verify($reg->publicKey->signingPublicKey, $sig, 'application-data'));
            $this->assertFalse($chat->verify($reg->publicKey->signingPublicKey, $sig, 'tampered'));
        } finally {
            $chat->close();
        }

        $this->assertTrue($chat->isClosed());
        $chat->close(); // idempotent
        TestHelper::expectThrows(InvalidStateException::class, static fn () => $chat->isUnlocked());
    }

    public function testMessageForwardReplyReactionEditEntitiesQuickReplyAndCtas(): void
    {
        $alice = new Party('1001', setIdentity: true, cacheKeys: true);
        $bob = new Party('1002', setIdentity: true, cacheKeys: true);
        try {
            $kc = new KeyChange($alice, [$alice, $bob], '1001:1002');
            $this->assertSame('[REDACTED]', $kc->prepared->__debugInfo()['conversationKey']);
            $this->assertArrayNotHasKey('conversation_key', $kc->prepared->toArray());

            $bob->chat->setSigningKeys([$alice->signingKey(), $bob->signingKey()]);
            $alice->chat->setSigningKeys([$alice->signingKey(), $bob->signingKey()]);
            $bob->chat->decryptEvents(new DecryptEventsParams([$kc->eventB64]));

            // Text message with UTF-16 astral emoji entity, QuickReply request, and CTA.
            $text = '🚀 hi @bob check https://example.com';
            $mentionStart = ChatXdkUtilities::utf8ByteOffsetToUtf16($text, strpos($text, '@bob'));
            $mentionEnd = ChatXdkUtilities::utf8ByteOffsetToUtf16($text, strpos($text, '@bob') + strlen('@bob'));
            $this->assertSame(6, $mentionStart);
            $this->assertSame(10, $mentionEnd);

            $qrReq = QuickReply::request(new QuickReplyOptionsRequest(
                id: 'req-1',
                options: [
                    new QuickReplyOption(id: 'opt-yes', label: 'Yes', metadata: 'm1', description: 'Confirm'),
                    new QuickReplyOption(id: 'opt-no', label: 'No'),
                ],
            ));
            $cta = new CallToAction(label: 'Open docs', url: 'https://example.com/docs');

            $msgPayload = $alice->chat->encryptMessage(new EncryptMessageParams(
                conversationId: '1001:1002',
                text: $text,
                entities: [new EntityDescriptor($mentionStart, $mentionEnd, 'mention')],
                quickReply: $qrReq,
                ctas: [$cta],
                shouldNotify: true,
                ttlMsec: 86_400_000,
            ));
            $msgEvB64 = TestHelper::deliverEvent($msgPayload->eventB64, '2100000000000000001');
            $decMsg = $bob->chat->decryptEvent(new DecryptEventParams($msgEvB64));
            $this->assertSame('Message', $decMsg['type']);
            $this->assertTrue($decMsg['verified']);
            $this->assertSame($text, $decMsg['content']['text']);

            // Symmetry check: deserialize QuickReply & CallToAction from decrypted event and resend unchanged!
            $roundTrippedQr = QuickReply::fromArray($decMsg['content']['quick_reply']);
            $this->assertNotNull($roundTrippedQr);
            $roundTrippedCta = CallToAction::fromArray($decMsg['content']['ctas'][0]);
            $this->assertNotNull($roundTrippedCta);

            $resent = $bob->chat->encryptMessage(new EncryptMessageParams(
                conversationId: '1001:1002',
                text: 'echoing qr and cta',
                quickReply: $roundTrippedQr,
                ctas: [$roundTrippedCta],
            ));
            $decResent = $alice->chat->decryptEvent(new DecryptEventParams(TestHelper::deliverEvent($resent->eventB64, '2100000000000000002')));
            $this->assertSame($decMsg['content']['quick_reply'], $decResent['content']['quick_reply']);
            $this->assertSame($decMsg['content']['ctas'], $decResent['content']['ctas']);

            // QuickReply response round-trip.
            $qrRes = QuickReply::response(new QuickReplyOptionsResponse(
                requestId: 'req-1',
                metadata: 'm1',
                selectedOptionId: 'opt-yes',
            ));
            $replyPayload = $bob->chat->encryptReply(new EncryptReplyParams(
                conversationId: '1001:1002',
                text: 'replied yes',
                replyToEvent: $msgEvB64,
                quickReply: $qrRes,
            ));
            $decReply = $alice->chat->decryptEvent(new DecryptEventParams(TestHelper::deliverEvent($replyPayload->eventB64, '2100000000000000003')));
            $this->assertSame('replied yes', $decReply['content']['text']);
            $this->assertSame('opt-yes', $decReply['content']['quick_reply']['response']['options']['selected_option_id']);

            // Forward message.
            $fwd = $bob->chat->encryptForward(new EncryptForwardParams(
                conversationId: '1001:1002',
                forwardedText: $text,
                forwardedEntities: [new EntityDescriptor($mentionStart, $mentionEnd, 'mention')],
                text: 'fyi',
            ));
            $decFwd = $alice->chat->decryptEvent(new DecryptEventParams(TestHelper::deliverEvent($fwd->eventB64, '2100000000000000004')));
            $this->assertSame('fyi', $decFwd['content']['text']);
            $this->assertSame($text, $decFwd['content']['forwarded_message']['message_text']);

            // Reaction add & remove.
            $reactAdd = $bob->chat->encryptAddReaction(new EncryptReactionParams(emoji: '🔥', targetEvent: $msgEvB64));
            $decReactAdd = $alice->chat->decryptEvent(new DecryptEventParams(TestHelper::deliverEvent($reactAdd->eventB64, '2100000000000000005')));
            $this->assertSame('Reaction', $decReactAdd['content']['content_type']);
            $this->assertSame('🔥', $decReactAdd['content']['emoji']);

            $reactRem = $bob->chat->encryptRemoveReaction(new EncryptReactionParams(emoji: '🔥', targetEvent: $msgEvB64));
            $decReactRem = $alice->chat->decryptEvent(new DecryptEventParams(TestHelper::deliverEvent($reactRem->eventB64, '2100000000000000006')));
            $this->assertSame('ReactionRemoved', $decReactRem['content']['content_type']);

            // Edit message.
            $edit = $alice->chat->encryptEdit(new EncryptEditParams(
                updatedText: 'updated message',
                targetEvent: $msgEvB64,
            ));
            $decEdit = $bob->chat->decryptEvent(new DecryptEventParams(TestHelper::deliverEvent($edit->eventB64, '2100000000000000007')));
            $this->assertSame('Edit', $decEdit['content']['content_type']);
            $this->assertSame('updated message', $decEdit['content']['updated_text']);

            // Invalid surrogate-splitting entity offset rejected.
            TestHelper::expectThrows(InvalidInputException::class, static function () use ($alice): void {
                $alice->chat->encryptMessage(new EncryptMessageParams(
                    conversationId: '1001:1002',
                    text: '🚀 hi',
                    entities: [new EntityDescriptor(0, 1, 'mention')],
                ));
            });

            // Invalid quick reply (both request and response set) rejected.
            TestHelper::expectThrows(InvalidInputException::class, static function () use ($alice, $qrReq, $qrRes): void {
                $alice->chat->encryptMessage(new EncryptMessageParams(
                    conversationId: '1001:1002',
                    text: 'bad qr',
                    quickReply: new QuickReply(request: $qrReq->request, response: $qrRes->response),
                ));
            });
        } finally {
            $alice->close();
            $bob->close();
        }
    }

    public function testAttachmentsAndStreamingFiles(): void
    {
        $alice = new Party('2001', setIdentity: true, cacheKeys: true);
        $bob = new Party('2002', setIdentity: true, cacheKeys: true);
        try {
            $kc = new KeyChange($alice, [$alice, $bob], '2001:2002');
            $bob->chat->setSigningKeys([$alice->signingKey()]);
            $bob->chat->decryptEvents(new DecryptEventsParams([$kc->eventB64]));

            $plaintext = random_bytes(5000);
            $encSize = ChatXdkUtilities::encryptedFileSize(strlen($plaintext));
            $sha256B64 = ChatXdkUtilities::bytesToBase64(hash('sha256', $plaintext, true));

            // Media attachment + whole-file & streaming encrypt/decrypt.
            $msg = $alice->chat->encryptMessage(new EncryptMessageParams(
                conversationId: '2001:2002',
                text: 'file attached',
                attachments: [
                    AttachmentDescriptor::media(
                        mediaHashKey: 'mhk-file-1',
                        width: 640,
                        height: 480,
                        filesizeBytes: $encSize,
                        filename: 'clip.bin',
                        mediaType: 5,
                        plaintextSha256: $sha256B64,
                    ),
                ],
            ));
            $wholeEnc = $alice->chat->encryptFile(new EncryptFileParams($plaintext, $msg->eventB64, 'mhk-file-1'));
            $this->assertSame($encSize, strlen($wholeEnc));

            $streamEnc = '';
            $enc = $alice->chat->fileEncryptor(new FileEncryptorParams($msg->eventB64, 'mhk-file-1'));
            try {
                foreach (str_split($plaintext, 777) as $chunk) {
                    $streamEnc .= $enc->push($chunk);
                }
                $streamEnc .= $enc->finish();
            } finally {
                $enc->close();
            }
            $this->assertSame($encSize, strlen($streamEnc));
            $this->assertTrue($enc->isClosed());

            $delivered = TestHelper::deliverEvent($msg->eventB64, '2100000000000000001');
            $this->assertSame($plaintext, $bob->chat->decryptFile(new DecryptFileParams($wholeEnc, $delivered, 'mhk-file-1')));

            $streamDec = '';
            $dec = $bob->chat->fileDecryptor(new FileDecryptorParams($delivered, 'mhk-file-1'));
            try {
                foreach (str_split($streamEnc, 333) as $chunk) {
                    $streamDec .= $dec->push($chunk);
                }
                $streamDec .= $dec->finish();
            } finally {
                $dec->close();
            }
            $this->assertSame($plaintext, $streamDec);

            // Truncated ciphertext fails finish().
            $trunc = $bob->chat->fileDecryptor(new FileDecryptorParams($delivered, 'mhk-file-1'));
            try {
                $trunc->push(substr($streamEnc, 0, 50));
                TestHelper::expectThrows(DecryptionException::class, static fn () => $trunc->finish());
            } finally {
                $trunc->close();
            }

            // Standalone file under raw key (e.g. group avatar).
            $avatarKey = random_bytes(32);
            $encAvatar = $alice->chat->encryptFileWithKey(new EncryptFileWithKeyParams($plaintext, $avatarKey));
            $this->assertSame($plaintext, $bob->chat->decryptFileWithKey(new DecryptFileWithKeyParams($encAvatar, $avatarKey)));

            // URL card with banner/favicon and post attachment.
            $urlCard = AttachmentDescriptor::urlCard(
                url: 'https://example.com/article',
                displayTitle: 'Article',
                bannerImage: new UrlAttachmentImageDescriptor('mhk-banner', 256, 'banner.jpg', 800, 400),
                faviconImage: new UrlAttachmentImageDescriptor('mhk-fav', 128, 'fav.png', 32, 32),
            );
            $urlMsg = $alice->chat->encryptMessage(new EncryptMessageParams('2001:2002', 'link', attachments: [$urlCard]));
            $this->assertNotEmpty($urlMsg->eventB64);

            $postMsg = $alice->chat->encryptMessage(new EncryptMessageParams(
                '2001:2002',
                'look',
                attachments: [AttachmentDescriptor::post(restId: '1234567890')],
            ));
            $this->assertNotEmpty($postMsg->eventB64);
        } finally {
            $alice->close();
            $bob->close();
        }
    }

    public function testAllPrepareGroupAndConversationActions(): void
    {
        $admin = new Party('3001', setIdentity: true, cacheKeys: true);
        $member = new Party('3002', setIdentity: true, cacheKeys: true);
        $extra = new Party('3003', setIdentity: true, cacheKeys: true);
        try {
            $pks = [$admin->publicKey(), $member->publicKey()];
            $created = $admin->chat->prepareGroupCreate(new GroupCreateParams(
                conversationId: 'g300',
                memberIds: ['3001', '3002'],
                adminIds: ['3001'],
                publicKeys: $pks,
                title: 'Initial Title',
                ttlMsec: 3600_000,
            ));
            $this->assertCount(2, $created->actionSignatures);
            $this->assertNotNull($created->encryptedTitle);
            $this->assertSame('Initial Title', $admin->chat->decrypt($created->encryptedTitle, (string) $created->conversationKey));

            $added = $admin->chat->prepareGroupMembersChange(new GroupMembersChangeParams(
                conversationId: 'g300',
                newMemberIds: ['3003'],
                currentMemberIds: ['3001', '3002'],
                currentAdminIds: ['3001'],
                currentPendingMemberIds: [],
                publicKeys: [$admin->publicKey(), $member->publicKey(), $extra->publicKey()],
                currentTitle: 'Initial Title',
                currentDescription: 'Desc',
                currentAvatarUrl: 'https://example.com/a.jpg',
                currentTtlMsec: 3600_000,
                currentScreenCaptureBlockingEnabled: true,
            ));
            $this->assertCount(2, $added->actionSignatures);

            $removed = $admin->chat->prepareGroupMembersRemove(new GroupMembersRemoveParams(
                conversationId: 'g300',
                userIds: ['3003'],
                publicKeys: $pks,
                title: 'Initial Title',
                description: 'Desc',
            ));
            $this->assertGreaterThan(1, count($removed->actionSignatures));

            $this->assertNotEmpty($admin->chat->prepareGroupAdminsAdd(new GroupAdminsAddParams('g300', ['3002']))->actionSignatures);
            $this->assertNotEmpty($admin->chat->prepareGroupAdminsRemove(new GroupAdminsRemoveParams('g300', ['3002']))->actionSignatures);
            $this->assertNotEmpty($admin->chat->prepareGroupTitleChange(new GroupTitleChangeParams('g300', 'New Title'))->encryptedValue);
            $this->assertNotEmpty($admin->chat->prepareGroupDescriptionChange(new GroupDescriptionChangeParams('g300', 'New Desc'))->encryptedValue);
            $this->assertNotEmpty($admin->chat->prepareGroupAvatarChange(new GroupAvatarChangeParams('g300', 'https://example.com/b.jpg'))->actionSignatures);
            $this->assertNotEmpty($admin->chat->prepareGroupInviteEnable(new GroupInviteEnableParams('g300', 'https://x.com/i/chat/invite/abc', 1900000000000, 'aff1'))->actionSignatures);
            $this->assertNotEmpty($admin->chat->prepareGroupInviteDisable(new GroupInviteDisableParams('g300'))->actionSignatures);
            $this->assertNotEmpty($extra->chat->prepareGroupJoinRequest(new GroupJoinRequestParams('g300', token: 'tok1'))->actionSignatures);
            $this->assertNotEmpty($admin->chat->prepareGroupJoinReject(new GroupJoinRejectParams('g300', ['3003']))->actionSignatures);
            $this->assertNotEmpty($admin->chat->prepareGroupLeave(new GroupLeaveParams('g300', promoteAdminId: '3002', conversationKeyVersion: $removed->conversationKeyVersion))->actionSignatures);

            $this->assertNotEmpty($admin->chat->prepareMessageTtlChange(new MessageTtlChangeParams('3001:3002', 60_000))->actionSignatures);
            $this->assertNotEmpty($admin->chat->prepareMessageTtlRemove(new MessageTtlRemoveParams('3001:3002'))->actionSignatures);
            $this->assertNotEmpty($admin->chat->prepareConversationMute(new ConversationMuteParams('3001:3002', true))->actionSignatures);
            $this->assertNotEmpty($admin->chat->prepareScreenCapture(new ScreenCaptureParams('3001:3002', ScreenCaptureChange::BlockingEnabled))->actionSignatures);
            $this->assertNotEmpty($admin->chat->prepareConversationArchive(new ConversationArchiveParams('3001:3002', true))->actionSignatures);
            $this->assertNotEmpty($admin->chat->prepareConversationDelete(new ConversationDeleteParams('3001:3002'))->actionSignatures);
            $this->assertNotEmpty($admin->chat->prepareMessageDelete(new MessageDeleteParams('3001:3002', ['101', '102'], true))->actionSignatures);
            $this->assertNotEmpty($admin->chat->prepareMarkConversationRead(new MarkConversationReadParams('3001:3002', '102', 1700000000000))->actionSignatures);
        } finally {
            $admin->close();
            $member->close();
            $extra->close();
        }
    }

    public function testConnectedAppModeOneOnOneAndGroup(): void
    {
        $appOwner = new Party('4001', setIdentity: true, cacheKeys: true, clientAppId: '99999');
        $user = new Party('4002', setIdentity: true, cacheKeys: true);
        $peer = new Party('4003', setIdentity: true, cacheKeys: true);
        try {
            $connectedApp = $appOwner->asConnectedApp('99999');
            $binding = TestHelper::signConnectedAppsBinding($user, [$connectedApp]);

            $userRecord = $user->publicKeyRecord(
                connectedApps: [$connectedApp],
                connectedAppsVersion: $binding['version'],
                connectedAppsBindingSignature: $binding['signature'],
            );
            $peerRecord = $peer->publicKeyRecord();

            $directory = [
                '4002' => [$userRecord],
                '4003' => [$peerRecord],
            ];
            $appOwner->chat->addPublicKeys($directory);
            $peer->chat->addPublicKeys($directory);

            // Connected-app 1:1 key change + send + 1:1 actions on behalf of $user ('4002')
            $kc = $appOwner->chat->prepareConversationKeyChange(new ConversationKeyChangeParams(
                conversationId: '4002:4003',
            ));
            $this->assertSame('4002:4003', $kc->conversationId);
            $this->assertNotEmpty($kc->connectedAppConversationKeys);
            $this->assertNotNull($kc->actionSignatures[0]->messageEventSignature->thirdPartyAppSignature);

            $kcEv = TestHelper::deliverAction($kc->actionSignatures[0], '4002', '4002:4003', '2100000000000000000');
            $sent = $appOwner->chat->encryptMessage(new EncryptMessageParams('4002:4003', 'sent via connected app'));
            $sentEv = TestHelper::deliverEvent($sent->eventB64, '2100000000000000001');

            $batch = $peer->chat->decryptEvents(new DecryptEventsParams([$kcEv, $sentEv]));
            $this->assertEmpty($batch->errors);
            $this->assertTrue($batch->events[0]->event['verified']);
            $this->assertTrue($batch->events[1]->event['verified']);
            $this->assertSame('sent via connected app', $batch->events[1]->event['content']['text']);

            // 1:1 actions in connected-app mode carry thirdPartyAppSignature
            $markRead = $appOwner->chat->prepareMarkConversationRead(new MarkConversationReadParams('4002:4003', '2100000000000000001'));
            $this->assertNotNull($markRead->actionSignatures[0]->messageEventSignature->thirdPartyAppSignature);
            $archive = $appOwner->chat->prepareConversationArchive(new ConversationArchiveParams('4002:4003', true));
            $this->assertNotNull($archive->actionSignatures[0]->messageEventSignature->thirdPartyAppSignature);
            $delConv = $appOwner->chat->prepareConversationDelete(new ConversationDeleteParams('4002:4003'));
            $this->assertNotNull($delConv->actionSignatures[0]->messageEventSignature->thirdPartyAppSignature);

            // Connected-app group create + send + group actions
            $grp = $appOwner->chat->prepareGroupCreate(new GroupCreateParams(
                conversationId: 'g400',
                memberIds: ['4002', '4003'],
                adminIds: ['4002'],
                senderId: '4002',
                title: 'Connected Group',
            ));
            $this->assertCount(2, $grp->actionSignatures);
            $this->assertNotNull($grp->actionSignatures[0]->messageEventSignature->thirdPartyAppSignature);
            $this->assertSame('99999', $grp->actionSignatures[0]->messageEventSignature->thirdPartyAppSignature->clientApplicationId);

            $grpSend = $appOwner->chat->encryptMessage(new EncryptMessageParams(
                conversationId: 'g400',
                text: 'connected group msg',
                senderId: '4002',
            ));
            $this->assertNotEmpty($grpSend->eventB64);
        } finally {
            $appOwner->close();
            $user->close();
            $peer->close();
        }
    }

    public function testUtilitiesAndUtf16OffsetHelpers(): void
    {
        $raw = "\x00\x01\x02\xfe\xff";
        $b64 = ChatXdkUtilities::bytesToBase64($raw);
        $this->assertSame('AAEC/v8=', $b64);
        $this->assertSame($raw, ChatXdkUtilities::base64ToBytes($b64));

        $hex = ChatXdkUtilities::bytesToHex($raw);
        $this->assertSame('000102feff', $hex);
        $this->assertSame($raw, ChatXdkUtilities::hexToBytes($hex));

        TestHelper::expectThrows(InvalidInputException::class, static fn () => ChatXdkUtilities::base64ToBytes('!!!not-base64!!!'));
        TestHelper::expectThrows(InvalidInputException::class, static fn () => ChatXdkUtilities::hexToBytes('zz'));

        // Minimal 1x1 PNG header
        $png = "\x89PNG\r\n\x1a\n" . pack('N', 13) . 'IHDR' . pack('NN', 320, 240) . "\x08\x02\x00\x00\x00";
        $this->assertSame('image/png', ChatXdkUtilities::detectMimeType($png));
        $dims = ChatXdkUtilities::detectImageDimensions($png);
        $this->assertNotNull($dims);
        $this->assertSame(320, $dims->width);
        $this->assertSame(240, $dims->height);
        $this->assertNull(ChatXdkUtilities::detectMimeType('plain text'));
        $this->assertNull(ChatXdkUtilities::detectImageDimensions('plain text'));

        $this->assertSame(24, ChatXdkUtilities::encryptedFileSize(0));
        $this->assertSame(24 + 1024 + 17, ChatXdkUtilities::encryptedFileSize(1024));
        TestHelper::expectThrows(InvalidInputException::class, static fn () => ChatXdkUtilities::encryptedFileSize(-1));

        // UTF-16 offset helpers (astral emoji = 4 UTF-8 bytes, 1 code point, 2 UTF-16 units)
        $s = 'a🚀b';
        $this->assertSame(0, ChatXdkUtilities::utf8ByteOffsetToUtf16($s, 0));
        $this->assertSame(1, ChatXdkUtilities::utf8ByteOffsetToUtf16($s, 1));
        $this->assertSame(3, ChatXdkUtilities::utf8ByteOffsetToUtf16($s, 5));
        $this->assertSame(4, ChatXdkUtilities::utf8ByteOffsetToUtf16($s, 6));
        $this->assertSame(3, ChatXdkUtilities::codePointOffsetToUtf16($s, 2));
        $this->assertSame(4, ChatXdkUtilities::codePointOffsetToUtf16($s, 3));

        // Mid-character UTF-8 byte offset rejected
        TestHelper::expectThrows(InvalidInputException::class, static fn () => ChatXdkUtilities::utf8ByteOffsetToUtf16($s, 2));
        // Out of range code point rejected
        TestHelper::expectThrows(InvalidInputException::class, static fn () => ChatXdkUtilities::codePointOffsetToUtf16($s, 99));
    }

    public function testSecurityInvariantsRejectUnverifiedByDefault(): void
    {
        $alice = new Party('5001', setIdentity: true, cacheKeys: true);
        $bob = new Party('5002', setIdentity: true, cacheKeys: true);
        try {
            $kc = new KeyChange($alice, [$alice, $bob], '5001:5002');
            $msg = TestHelper::sentMessage($alice, '5001:5002', $kc, 'signed message', sequenceId: '2100000000000000001');

            // Without Alice's signing key, decryptEvent rejects under default rejectUnverified = true.
            TestHelper::expectThrows(VerificationException::class, static function () use ($bob, $msg, $kc): void {
                $bob->chat->decryptEvent(new DecryptEventParams(
                    eventB64: $msg,
                    conversationKeys: [$kc->version => $kc->key],
                ));
            });

            // Disabling rejectUnverified allows reading with verified=false.
            $bob->chat->setRejectUnverified(false);
            $ev = $bob->chat->decryptEvent(new DecryptEventParams(
                eventB64: $msg,
                conversationKeys: [$kc->version => $kc->key],
            ));
            $this->assertFalse($ev['verified']);
            $this->assertSame('signed message', $ev['content']['text']);
        } finally {
            $alice->close();
            $bob->close();
        }
    }

    public function testExtractEntitiesAutoEntitiesAndReplyToEvents(): void
    {
        $extracted = ChatXdkUtilities::extractEntities('😂 @alice see https://x.com #news $AAPL bob@x.com');
        $this->assertCount(5, $extracted);
        $this->assertSame([3, 9, 'mention'], [$extracted[0]->start, $extracted[0]->end, $extracted[0]->entityType]);
        $this->assertSame([14, 27, 'url'], [$extracted[1]->start, $extracted[1]->end, $extracted[1]->entityType]);
        $this->assertSame([28, 33, 'hashtag'], [$extracted[2]->start, $extracted[2]->end, $extracted[2]->entityType]);
        $this->assertSame([34, 39, 'cashtag'], [$extracted[3]->start, $extracted[3]->end, $extracted[3]->entityType]);
        $this->assertSame([40, 49, 'email'], [$extracted[4]->start, $extracted[4]->end, $extracted[4]->entityType]);

        $alice = new Party('5001', setIdentity: true, cacheKeys: true);
        $bob = new Party('5002', setIdentity: true, cacheKeys: true);
        try {
            $kc = new KeyChange($alice, [$alice, $bob], '5001:5002');
            $ckMap = [$kc->version => $kc->key];
            $skeys = [$alice->signingKey(), $bob->signingKey()];

            $autoMsg = $alice->chat->encryptMessage(new EncryptMessageParams(
                conversationId: '5001:5002',
                text: 'hi @bob visit https://x.com',
                conversationKey: $kc->key,
                conversationKeyVersion: $kc->version,
            ));
            $decAuto = $bob->chat->decryptEvent(new DecryptEventParams(
                eventB64: $autoMsg->eventB64,
                conversationKeys: $ckMap,
                signingKeys: $skeys,
            ));
            $this->assertCount(2, $decAuto['content']['entities']);

            $emptyMsg = $alice->chat->encryptMessage(new EncryptMessageParams(
                conversationId: '5001:5002',
                text: 'hi @bob visit https://x.com',
                entities: [],
                conversationKey: $kc->key,
                conversationKeyVersion: $kc->version,
            ));
            $decEmpty = $bob->chat->decryptEvent(new DecryptEventParams(
                eventB64: $emptyMsg->eventB64,
                conversationKeys: $ckMap,
                signingKeys: $skeys,
            ));
            $this->assertArrayNotHasKey('entities', $decEmpty['content']);

            $prependSeq = static function (string $b64, string $seq): string {
                $raw = base64_decode($b64, true);
                assert(is_string($raw));
                $header = pack('CnN', 11, 1, strlen($seq)) . $seq;
                return base64_encode($header . $raw);
            };
            $origSeq = $prependSeq($autoMsg->eventB64, '100');

            $edit1 = $alice->chat->encryptEdit(new EncryptEditParams(
                targetEvent: $origSeq,
                updatedText: 'first edit',
                conversationKey: $kc->key,
                conversationKeyVersion: $kc->version,
            ));
            $edit2 = $alice->chat->encryptEdit(new EncryptEditParams(
                targetEvent: $origSeq,
                updatedText: 'final @alice https://x.com',
                conversationKey: $kc->key,
                conversationKeyVersion: $kc->version,
            ));
            $decEdit2 = $bob->chat->decryptEvent(new DecryptEventParams(
                eventB64: $edit2->eventB64,
                conversationKeys: $ckMap,
                signingKeys: $skeys,
            ));
            $this->assertCount(2, $decEdit2['content']['entities']);

            $clearEdit = $alice->chat->encryptEdit(new EncryptEditParams(
                targetEvent: $origSeq,
                updatedText: 'cleared @alice',
                entities: [],
                conversationKey: $kc->key,
                conversationKeyVersion: $kc->version,
            ));
            $decClear = $bob->chat->decryptEvent(new DecryptEventParams(
                eventB64: $clearEdit->eventB64,
                conversationKeys: $ckMap,
                signingKeys: $skeys,
            ));
            $this->assertArrayNotHasKey('entities', $decClear['content']);

            $reply = $bob->chat->encryptReply(new EncryptReplyParams(
                conversationId: '5001:5002',
                text: 'replying @alice',
                conversationKey: $kc->key,
                conversationKeyVersion: $kc->version,
                replyToEvents: [$prependSeq($edit2->eventB64, '102'), $origSeq, $prependSeq($edit1->eventB64, '101')],
            ));
            $decReply = $alice->chat->decryptEvent(new DecryptEventParams(
                eventB64: $reply->eventB64,
                conversationKeys: $ckMap,
                signingKeys: $skeys,
            ));
            $this->assertSame('Valid', $decReply['reply_preview_validation']);
            $this->assertCount(1, $decReply['content']['entities']);
            $this->assertSame('final @alice https://x.com', $decReply['content']['replying_to_preview']['message_text']);
        } finally {
            $alice->close();
            $bob->close();
        }
    }
}
