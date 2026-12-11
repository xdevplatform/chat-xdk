#!/usr/bin/env php
<?php

declare(strict_types=1);

/**
 * PHP binding parity & cross-binding interop driver.
 *
 * Drives the real XDevPlatform\ChatXdk ext-ffi binding in both direct mode and
 * connected-app mode, verifies error kinds, and produces/verifies the shared
 * InteropBundle JSON format used across Rust, Python, JS/WASM, Go, and PHP.
 */

require_once dirname(__DIR__, 2) . '/crates/php/tests/bootstrap.php';

use XDevPlatform\ChatXdk\ActionSignature;
use XDevPlatform\ChatXdk\AttachmentDescriptor;
use XDevPlatform\ChatXdk\CallToAction;
use XDevPlatform\ChatXdk\Chat;
use XDevPlatform\ChatXdk\ChatXdkUtilities;
use XDevPlatform\ChatXdk\ConnectedApp;
use XDevPlatform\ChatXdk\ConversationArchiveParams;
use XDevPlatform\ChatXdk\ConversationDeleteParams;
use XDevPlatform\ChatXdk\ConversationKeyChangeParams;
use XDevPlatform\ChatXdk\ConversationMuteParams;
use XDevPlatform\ChatXdk\DecryptEventParams;
use XDevPlatform\ChatXdk\DecryptEventsParams;
use XDevPlatform\ChatXdk\DecryptFileParams;
use XDevPlatform\ChatXdk\DecryptFileWithKeyParams;
use XDevPlatform\ChatXdk\EncryptEditParams;
use XDevPlatform\ChatXdk\EncryptFileParams;
use XDevPlatform\ChatXdk\EncryptFileWithKeyParams;
use XDevPlatform\ChatXdk\EncryptForwardParams;
use XDevPlatform\ChatXdk\EncryptMessageParams;
use XDevPlatform\ChatXdk\EncryptReactionParams;
use XDevPlatform\ChatXdk\EncryptReplyParams;
use XDevPlatform\ChatXdk\GroupAdminsAddParams;
use XDevPlatform\ChatXdk\GroupAdminsRemoveParams;
use XDevPlatform\ChatXdk\GroupCreateParams;
use XDevPlatform\ChatXdk\GroupDescriptionChangeParams;
use XDevPlatform\ChatXdk\GroupInviteDisableParams;
use XDevPlatform\ChatXdk\GroupInviteEnableParams;
use XDevPlatform\ChatXdk\GroupLeaveParams;
use XDevPlatform\ChatXdk\GroupMembersChangeParams;
use XDevPlatform\ChatXdk\GroupMembersRemoveParams;
use XDevPlatform\ChatXdk\GroupTitleChangeParams;
use XDevPlatform\ChatXdk\ImportKeysParams;
use XDevPlatform\ChatXdk\InvalidInputException;
use XDevPlatform\ChatXdk\MarkConversationReadParams;
use XDevPlatform\ChatXdk\MessageDeleteParams;
use XDevPlatform\ChatXdk\MessageTtlChangeParams;
use XDevPlatform\ChatXdk\MessageTtlRemoveParams;
use XDevPlatform\ChatXdk\PublicKeyInput;
use XDevPlatform\ChatXdk\QuickReply;
use XDevPlatform\ChatXdk\QuickReplyOption;
use XDevPlatform\ChatXdk\QuickReplyOptionsRequest;
use XDevPlatform\ChatXdk\ScreenCaptureChange;
use XDevPlatform\ChatXdk\ScreenCaptureParams;
use XDevPlatform\ChatXdk\SetIdentityParams;
use XDevPlatform\ChatXdk\VerificationException;

const PARITY_CLIENT_APP_ID = '900001';

function parityThriftStr(int $fieldId, string $value): string
{
    return pack('CnN', 11, $fieldId, strlen($value)) . $value;
}

function parityThriftStruct(int $fieldId, string $body): string
{
    return pack('Cn', 12, $fieldId) . $body;
}

function parityB64Decode(string $b64): string
{
    $pad = (4 - (strlen($b64) % 4)) % 4;
    $raw = base64_decode($pad === 0 ? $b64 : $b64 . str_repeat('=', $pad), true);
    if (!is_string($raw)) {
        throw new \RuntimeException('Invalid base64');
    }
    return $raw;
}

function parityDeliverSend(string $eventB64, string $seq): string
{
    return base64_encode(parityThriftStr(1, $seq) . parityB64Decode($eventB64));
}

function parityDeliverAction(ActionSignature $action, string $senderId, string $convId, string $seq): string
{
    $sig = $action->messageEventSignature;
    $sigBuf = '';
    if ($sig->signature !== '') {
        $sigBuf .= parityThriftStr(1, $sig->signature);
    }
    if ($sig->publicKeyVersion !== '') {
        $sigBuf .= parityThriftStr(2, $sig->publicKeyVersion);
    }
    if ($sig->signatureVersion !== '') {
        $sigBuf .= parityThriftStr(3, $sig->signatureVersion);
    }
    if ($sig->thirdPartyAppSignature !== null) {
        $app = $sig->thirdPartyAppSignature;
        $inner = '';
        if ($app->clientApplicationId !== null && $app->clientApplicationId !== '') {
            $inner .= parityThriftStr(1, $app->clientApplicationId);
        }
        if ($app->ownerUserId !== null && $app->ownerUserId !== '') {
            $inner .= parityThriftStr(2, $app->ownerUserId);
        }
        $inner .= parityThriftStr(3, $app->signature);
        $inner .= parityThriftStr(4, $app->publicKeyVersion);
        $inner .= parityThriftStr(5, $app->signatureVersion);
        $inner .= "\x00";
        $sigBuf .= parityThriftStruct(6, $inner);
    }
    $sigBuf .= "\x00";

    $delivered = parityThriftStr(1, $seq)
        . parityThriftStr(2, $action->messageId)
        . parityThriftStr(3, $senderId)
        . parityThriftStr(4, $convId)
        . parityThriftStr(6, '1700000000000')
        . parityThriftStruct(7, parityB64Decode($action->encodedMessageEventDetail))
        . parityThriftStruct(9, $sigBuf)
        . "\x00";

    return base64_encode($delivered);
}

function writeParityBundle(string $outPath): void
{
    $alice = new Chat();
    $bob = new Chat();
    $appOwner = new Chat();
    try {
        $aliceReg = $alice->generateKeypairs()->publicKey;
        $alice->setIdentity(new SetIdentityParams('1111', '1'));
        $alice->setCacheKeys(true);

        $bobReg = $bob->generateKeypairs()->publicKey;
        $bob->setIdentity(new SetIdentityParams('2222', '1'));
        $bob->setCacheKeys(true);

        $appReg = $appOwner->generateKeypairs()->publicKey;
        $appOwner->setIdentity(new SetIdentityParams('9999', '1', clientAppId: PARITY_CLIENT_APP_ID));
        $appOwner->setCacheKeys(true);

        $appEntry = [
            'client_app_id' => PARITY_CLIENT_APP_ID,
            'owner_id' => '9999',
            'public_key' => $appReg->publicKey,
            'public_key_version' => '1',
            'signing_public_key' => $appReg->signingPublicKey,
            'identity_public_key_signature' => $appReg->identityPublicKeySignature,
        ];
        $aliceRec = [
            'public_key_version' => '1',
            'public_key' => $aliceReg->publicKey,
            'signing_public_key' => $aliceReg->signingPublicKey,
            'identity_public_key_signature' => $aliceReg->identityPublicKeySignature,
            'connected_apps' => [$appEntry],
        ];
        $bobRec = [
            'public_key_version' => '1',
            'public_key' => $bobReg->publicKey,
            'signing_public_key' => $bobReg->signingPublicKey,
            'identity_public_key_signature' => $bobReg->identityPublicKeySignature,
        ];
        $appRec = [
            'public_key_version' => '1',
            'public_key' => $appReg->publicKey,
            'signing_public_key' => $appReg->signingPublicKey,
            'identity_public_key_signature' => $appReg->identityPublicKeySignature,
        ];
        $roster = ['1111' => [$aliceRec], '2222' => [$bobRec], '9999' => [$appRec]];
        $alice->addPublicKeys($roster);
        $bob->addPublicKeys($roster);
        $appOwner->addPublicKeys($roster);

        $ck = $alice->prepareConversationKeyChange(new ConversationKeyChangeParams(
            publicKeys: [
                new PublicKeyInput('1111', $aliceReg->publicKey, '1', [ConnectedApp::fromArray($appEntry)]),
                new PublicKeyInput('2222', $bobReg->publicKey, '1'),
            ],
        ));
        $ckVer = $ck->conversationKeyVersion;
        $ckEv = parityDeliverAction($ck->actionSignatures[0], '1111', '1111:2222', '90010');

        $appInit = $appOwner->decryptEvents(new DecryptEventsParams([$ckEv]));
        if ($appInit->errors !== [] || !isset($appInit->conversationKeys->keys[$ckVer])) {
            throw new \RuntimeException('PHP appOwner failed initial CKCE decrypt: ' . json_encode($appInit->errors));
        }

        // Direct sends + 1:1 actions
        $directText = 'Direct hello from php-ffi café';
        $m1 = $alice->encryptMessage(new EncryptMessageParams(
            conversationId: '1111:2222',
            text: $directText,
            quickReply: QuickReply::request(new QuickReplyOptionsRequest(
                id: 'qr-php',
                options: [new QuickReplyOption(id: '1', label: 'Yes')],
            )),
            ctas: [new CallToAction(label: 'Open', url: 'https://x.com')],
        ));
        $m1Ev = parityDeliverSend($m1->eventB64, '90011');
        $r1 = $alice->encryptReply(new EncryptReplyParams('1111:2222', 'PHP reply', replyToEvent: $m1Ev));
        $r1Ev = parityDeliverSend($r1->eventB64, '90012');
        $rx1 = $alice->encryptAddReaction(new EncryptReactionParams('🔥', targetEvent: $m1Ev));
        $rx1Ev = parityDeliverSend($rx1->eventB64, '90013');
        $ed1 = $alice->encryptEdit(new EncryptEditParams('Edited from php', targetEvent: $m1Ev));
        $ed1Ev = parityDeliverSend($ed1->eventB64, '90014');
        $fw1 = $alice->encryptForward(new EncryptForwardParams('1111:2222', 'Forwarded from php'));
        $fw1Ev = parityDeliverSend($fw1->eventB64, '90015');
        $rd1 = $alice->prepareMarkConversationRead(new MarkConversationReadParams('1111:2222', '90011', 1700000001000));
        $rd1Ev = parityDeliverAction($rd1->actionSignatures[0], '1111', '1111:2222', '90016');
        $ar1 = $alice->prepareConversationArchive(new ConversationArchiveParams('1111:2222', true));
        $ar1Ev = parityDeliverAction($ar1->actionSignatures[0], '1111', '1111:2222', '90017');
        $mu1 = $alice->prepareConversationMute(new ConversationMuteParams('1111:2222', true));
        $mu1Ev = parityDeliverAction($mu1->actionSignatures[0], '1111', '1111:1111', '90018');
        $tt1 = $alice->prepareMessageTtlChange(new MessageTtlChangeParams('1111:2222', 60000));
        $tt1Ev = parityDeliverAction($tt1->actionSignatures[0], '1111', '1111:2222', '90019');
        $sc1 = $alice->prepareScreenCapture(new ScreenCaptureParams('1111:2222', ScreenCaptureChange::BlockingEnabled));
        $sc1Ev = parityDeliverAction($sc1->actionSignatures[0], '1111', '1111:2222', '90020');
        $dl1 = $alice->prepareMessageDelete(new MessageDeleteParams('1111:2222', ['90011'], false));
        $dl1Ev = parityDeliverAction($dl1->actionSignatures[0], '1111', '1111:2222', '90021');

        // Connected-app sends + read receipt
        $appText = 'Connected-app hello from php-ffi';
        $am1 = $appOwner->encryptMessage(new EncryptMessageParams('1111:2222', $appText));
        $am1Ev = parityDeliverSend($am1->eventB64, '90030');
        $arApp = $appOwner->encryptReply(new EncryptReplyParams('1111:2222', 'Connected-app reply', replyToEvent: $am1Ev));
        $arAppEv = parityDeliverSend($arApp->eventB64, '90031');
        $ard = $appOwner->prepareMarkConversationRead(new MarkConversationReadParams('1111:2222', '90030', 1700000002000));
        $ardEv = parityDeliverAction($ard->actionSignatures[0], '1111', '1111:2222', '90032');

        // Media
        $mediaPt = '';
        for ($i = 0; $i < 2048; $i++) {
            $mediaPt .= chr(($i * 19 + 3) & 0xFF);
        }
        $mhk = 'php-interop-media-1';
        $mm = $alice->encryptMessage(new EncryptMessageParams(
            conversationId: '1111:2222',
            text: 'php media',
            attachments: [
                AttachmentDescriptor::media(
                    mediaHashKey: $mhk,
                    width: 100,
                    height: 100,
                    filesizeBytes: ChatXdkUtilities::encryptedFileSize(strlen($mediaPt)),
                    filename: 'php.bin',
                    mediaType: 5,
                    plaintextSha256: base64_encode(hash('sha256', $mediaPt, true)),
                ),
            ],
        ));
        $mmEv = parityDeliverSend($mm->eventB64, '90040');
        $mediaEnc = $alice->encryptFile(new EncryptFileParams($mediaPt, $mm->eventB64, $mhk));
        $standaloneKey = str_repeat(chr(0x5A), 32);
        $standaloneEnc = $alice->encryptFileWithKey(new EncryptFileWithKeyParams($mediaPt, $standaloneKey));

        // Group
        $gid = 'g77777';
        $gc = $alice->prepareGroupCreate(new GroupCreateParams(
            conversationId: $gid,
            memberIds: ['1111', '2222'],
            adminIds: ['1111'],
            publicKeys: [
                new PublicKeyInput('1111', $aliceReg->publicKey, '1'),
                new PublicKeyInput('2222', $bobReg->publicKey, '1'),
            ],
            title: 'PHP Group',
        ));
        $gEvents = [];
        foreach ($gc->actionSignatures as $idx => $a) {
            $gEvents[] = parityDeliverAction($a, '1111', $gid, (string) (91000 + $idx));
        }
        $gText = 'Group hello from php-ffi';
        $gm = $alice->encryptMessage(new EncryptMessageParams($gid, $gText));
        $gEvents[] = parityDeliverSend($gm->eventB64, '91010');

        // Error-kind parity check
        $gotInvalid = false;
        try {
            $alice->setIdentity(new SetIdentityParams('not-numeric', '1'));
        } catch (InvalidInputException) {
            $gotInvalid = true;
        }
        if (!$gotInvalid) {
            throw new \RuntimeException('Expected InvalidInputException on non-numeric userId');
        }

        $signedPayload = 'chat-xdk-php-parity-payload-v1';
        $sig = $alice->sign($signedPayload);

        $bobEntry = null;
        foreach ($ck->conversationParticipantKeys as $k) {
            if ($k->userId === '2222') {
                $bobEntry = $k;
                break;
            }
        }
        if ($bobEntry === null) {
            throw new \RuntimeException('Missing Bob participant key');
        }
        $eciesPt = $bob->decryptConversationKey($bobEntry->encryptedConversationKey);

        $bundle = [
            'producer' => 'php-ffi',
            'v1_send' => true,
            'alice_id' => '1111',
            'bob_id' => '2222',
            'app_owner_id' => '9999',
            'client_app_id' => PARITY_CLIENT_APP_ID,
            'key_version' => '1',
            'alice_private_keys_b64' => base64_encode($alice->exportKeys()),
            'bob_private_keys_b64' => base64_encode($bob->exportKeys()),
            'app_owner_private_keys_b64' => base64_encode($appOwner->exportKeys()),
            'alice_public_key_record' => $aliceRec,
            'bob_public_key_record' => $bobRec,
            'app_owner_public_key_record' => $appRec,
            'conversation_id' => '1111:2222',
            'conversation_key_version' => $ckVer,
            'conversation_key_b64' => base64_encode($eciesPt),
            'ckce_event_b64' => $ckEv,
            'direct_events' => [$m1Ev, $r1Ev, $rx1Ev, $ed1Ev, $fw1Ev, $rd1Ev, $ar1Ev, $mu1Ev, $tt1Ev, $sc1Ev, $dl1Ev],
            'direct_expected_text' => $directText,
            'connected_app_events' => [$am1Ev, $arAppEv, $ardEv],
            'connected_app_expected_text' => $appText,
            'media_event_b64' => $mmEv,
            'media_hash_key' => $mhk,
            'media_plaintext_b64' => base64_encode($mediaPt),
            'media_encrypted_b64' => base64_encode($mediaEnc),
            'standalone_key_b64' => base64_encode($standaloneKey),
            'standalone_encrypted_b64' => base64_encode($standaloneEnc),
            'group_id' => $gid,
            'group_events' => $gEvents,
            'group_expected_text' => $gText,
            'ecies_plaintext_b64' => base64_encode($eciesPt),
            'ecies_ciphertext_for_bob_b64' => $bobEntry->encryptedConversationKey,
            'secretbox_plaintext_b64' => base64_encode('php-placeholder'),
            'secretbox_ciphertext_b64' => '',
            'signed_payload_utf8' => $signedPayload,
            'alice_signature_b64' => base64_encode($sig),
        ];

        file_put_contents($outPath, json_encode($bundle, \JSON_PRETTY_PRINT | \JSON_THROW_ON_ERROR));
        fwrite(STDOUT, "PHP wrote parity bundle to {$outPath}\n");
    } finally {
        $alice->close();
        $bob->close();
        $appOwner->close();
    }
}

function verifyParityBundle(string $inPath): void
{
    /** @var array<string, mixed> $b */
    $b = json_decode((string) file_get_contents($inPath), true, 512, \JSON_THROW_ON_ERROR);
    $roster = [
        (string) $b['alice_id'] => [$b['alice_public_key_record']],
        (string) $b['bob_id'] => [$b['bob_public_key_record']],
        (string) $b['app_owner_id'] => [$b['app_owner_public_key_record']],
    ];

    $bob = new Chat();
    $app = new Chat();
    $fresh = new Chat();
    try {
        $bob->importKeys(new ImportKeysParams(parityB64Decode((string) $b['bob_private_keys_b64']), signingKeyVersion: (string) $b['key_version']));
        $bob->setIdentity(new SetIdentityParams((string) $b['bob_id'], (string) $b['key_version']));
        $bob->setCacheKeys(true);
        $bob->addPublicKeys($roster);

        $events = array_merge(
            [(string) $b['ckce_event_b64']],
            $b['direct_events'],
            $b['connected_app_events'],
            [(string) $b['media_event_b64']],
        );
        $res = $bob->decryptEvents(new DecryptEventsParams($events));
        if ($res->errors !== []) {
            throw new \RuntimeException("PHP Bob failed decrypting {$b['producer']}: " . json_encode($res->errors));
        }

        $keysMap = $res->conversationKeys->keys;
        $expectedKey = parityB64Decode((string) $b['conversation_key_b64']);
        if (($keysMap[(string) $b['conversation_key_version']] ?? null) !== $expectedKey) {
            throw new \RuntimeException("PHP conversation key mismatch for {$b['producer']}");
        }

        $texts = [];
        foreach ($res->events as $item) {
            $ev = $item->event;
            if (($ev['type'] ?? null) === 'Message' && !empty($ev['verified'])) {
                $texts[] = $ev['content']['text'] ?? null;
            }
        }
        if (!in_array($b['direct_expected_text'], $texts, true)) {
            throw new \RuntimeException("Missing direct text from {$b['producer']}");
        }
        if (!in_array($b['connected_app_expected_text'], $texts, true)) {
            throw new \RuntimeException("Missing connected-app text from {$b['producer']}");
        }

        $mediaPt = parityB64Decode((string) $b['media_plaintext_b64']);
        $decMedia = $bob->decryptFile(new DecryptFileParams(
            encrypted: parityB64Decode((string) $b['media_encrypted_b64']),
            eventB64: (string) $b['media_event_b64'],
            mediaHashKey: (string) $b['media_hash_key'],
            conversationKeys: $keysMap,
        ));
        if ($decMedia !== $mediaPt) {
            throw new \RuntimeException("Media decrypt mismatch from {$b['producer']}");
        }

        $decStandalone = $bob->decryptFileWithKey(new DecryptFileWithKeyParams(
            encrypted: parityB64Decode((string) $b['standalone_encrypted_b64']),
            key: parityB64Decode((string) $b['standalone_key_b64']),
        ));
        if ($decStandalone !== $mediaPt) {
            throw new \RuntimeException("Standalone file decrypt mismatch from {$b['producer']}");
        }

        $gres = $bob->decryptEvents(new DecryptEventsParams($b['group_events']));
        if ($gres->errors !== []) {
            throw new \RuntimeException("PHP group errors for {$b['producer']}: " . json_encode($gres->errors));
        }
        $gtexts = [];
        foreach ($gres->events as $item) {
            if (($item->event['type'] ?? null) === 'Message') {
                $gtexts[] = $item->event['content']['text'] ?? null;
            }
        }
        if (!in_array($b['group_expected_text'], $gtexts, true)) {
            throw new \RuntimeException("Missing group text from {$b['producer']}");
        }

        // Connected app unwraps CKCE via third_party_integration_keys
        $app->importKeys(new ImportKeysParams(parityB64Decode((string) $b['app_owner_private_keys_b64']), signingKeyVersion: (string) $b['key_version']));
        $app->setIdentity(new SetIdentityParams((string) $b['app_owner_id'], (string) $b['key_version'], clientAppId: (string) $b['client_app_id']));
        $app->setCacheKeys(true);
        $app->addPublicKeys($roster);
        $appRes = $app->decryptEvents(new DecryptEventsParams([(string) $b['ckce_event_b64'], (string) $b['direct_events'][0]]));
        if ($appRes->errors !== []) {
            throw new \RuntimeException("PHP connected-app errors for {$b['producer']}: " . json_encode($appRes->errors));
        }

        // Strict verification: decryptEvent without signing keys must throw VerificationException
        $threwVerify = false;
        try {
            $fresh->decryptEvent(new DecryptEventParams((string) $b['direct_events'][0], conversationKeys: $keysMap));
        } catch (VerificationException) {
            $threwVerify = true;
        }
        if (!$threwVerify) {
            throw new \RuntimeException('Expected VerificationException without signing keys');
        }

        $sigOk = $bob->verify(
            (string) $b['alice_public_key_record']['signing_public_key'],
            parityB64Decode((string) $b['alice_signature_b64']),
            (string) $b['signed_payload_utf8'],
        );
        if (!$sigOk) {
            throw new \RuntimeException("Signature verify failed for {$b['producer']}");
        }
        fwrite(STDOUT, "PHP verified bundle from '{$b['producer']}' cleanly\n");
    } finally {
        $bob->close();
        $app->close();
        $fresh->close();
    }
}

function phpScreenCaptureEnum(string $name): ScreenCaptureChange
{
    return match ($name) {
        'DetectionEnabled' => ScreenCaptureChange::DetectionEnabled,
        'DetectionDisabled' => ScreenCaptureChange::DetectionDisabled,
        'BlockingEnabled' => ScreenCaptureChange::BlockingEnabled,
        'BlockingDisabled' => ScreenCaptureChange::BlockingDisabled,
        default => throw new \InvalidArgumentException("Unknown ScreenCaptureChange: {$name}"),
    };
}

function runPhpLiveWorker(): void
{
    /** @var array<string, Chat> $chats */
    $chats = [];
    $nextId = 1;
    try {
        while (($rawLine = fgets(STDIN)) !== false) {
            $line = trim($rawLine);
            if ($line === '') {
                continue;
            }
            try {
                /** @var array<string, mixed> $req */
                $req = json_decode($line, true, 512, \JSON_THROW_ON_ERROR);
                $op = (string) ($req['op'] ?? '');
                $result = match ($op) {
                    'create_chat' => (static function () use (&$chats, &$nextId, $req): array {
                        $cid = 'c' . ($nextId++);
                        $chat = new Chat();
                        $chat->setRejectUnverified((bool) ($req['reject_unverified'] ?? true));
                        $chat->setCacheKeys(true);
                        $genPk = null;
                        $kv = (string) $req['key_version'];
                        if (!empty($req['private_keys_b64'])) {
                            $chat->importKeys(new ImportKeysParams(parityB64Decode((string) $req['private_keys_b64']), signingKeyVersion: $kv));
                        } else {
                            $reg = $chat->generateKeypairs()->publicKey;
                            $genPk = [
                                'public_key' => $reg->publicKey,
                                'signing_public_key' => $reg->signingPublicKey,
                                'identity_public_key_signature' => $reg->identityPublicKeySignature,
                            ];
                        }
                        $chat->setIdentity(new SetIdentityParams(
                            (string) $req['user_id'],
                            $kv,
                            clientAppId: isset($req['client_app_id']) ? (string) $req['client_app_id'] : null,
                        ));
                        if (!empty($req['public_keys'])) {
                            $chat->addPublicKeys($req['public_keys']);
                        }
                        $chats[$cid] = $chat;
                        return ['chat_id' => $cid, 'generated_public_key' => $genPk];
                    })(),
                    'close_chat' => (static function () use (&$chats, $req): array {
                        $cid = (string) $req['chat_id'];
                        if (isset($chats[$cid])) {
                            $chats[$cid]->close();
                            unset($chats[$cid]);
                        }
                        return [];
                    })(),
                    'add_public_keys' => (static function () use (&$chats, $req): array {
                        $chats[(string) $req['chat_id']]->addPublicKeys($req['public_keys']);
                        return [];
                    })(),
                    'encrypted_file_size' => ['encrypted_size' => ChatXdkUtilities::encryptedFileSize((int) $req['plaintext_size'])],
                    'prepare_conversation_key_change' => (static function () use (&$chats, $req): array {
                        $p = $chats[(string) $req['chat_id']]->prepareConversationKeyChange(new ConversationKeyChangeParams(
                            senderId: isset($req['sender_id']) ? (string) $req['sender_id'] : null,
                            conversationId: isset($req['conversation_id']) ? (string) $req['conversation_id'] : null,
                            memberIds: $req['member_ids'] ?? null,
                        ));
                        return [
                            'request_body' => $p->requestBody,
                            'conversation_key_b64' => base64_encode($p->conversationKey),
                            'conversation_key_version' => $p->conversationKeyVersion,
                        ];
                    })(),
                    'encrypt_message' => (static function () use (&$chats, $req): array {
                        $atts = null;
                        if (!empty($req['attachments'])) {
                            $atts = [];
                            foreach ($req['attachments'] as $a) {
                                $atts[] = AttachmentDescriptor::media(
                                    mediaHashKey: (string) $a['media_hash_key'],
                                    width: (int) $a['width'],
                                    height: (int) $a['height'],
                                    filesizeBytes: (int) $a['filesize_bytes'],
                                    filename: (string) $a['filename'],
                                    mediaType: isset($a['media_type']) ? (int) $a['media_type'] : null,
                                    plaintextSha256: isset($a['plaintext_sha256']) ? (string) $a['plaintext_sha256'] : null,
                                );
                            }
                        }
                        $p = $chats[(string) $req['chat_id']]->encryptMessage(new EncryptMessageParams(
                            conversationId: (string) $req['conversation_id'],
                            text: (string) $req['text'],
                            senderId: isset($req['sender_id']) ? (string) $req['sender_id'] : null,
                            conversationKey: !empty($req['conversation_key_b64']) ? parityB64Decode((string) $req['conversation_key_b64']) : null,
                            conversationKeyVersion: isset($req['conversation_key_version']) ? (string) $req['conversation_key_version'] : null,
                            attachments: $atts,
                        ));
                        return ['request_body' => $p->requestBody, 'event_b64' => $p->eventB64];
                    })(),
                    'encrypt_file' => [
                        'ciphertext_b64' => base64_encode($chats[(string) $req['chat_id']]->encryptFile(new EncryptFileParams(
                            parityB64Decode((string) $req['plaintext_b64']),
                            (string) $req['event_b64'],
                            (string) $req['media_hash_key'],
                        ))),
                    ],
                    'decrypt_file' => (static function () use (&$chats, $req): array {
                        $ckm = [];
                        foreach (($req['conversation_keys'] ?? []) as $k => $v) {
                            $ckm[(string) $k] = parityB64Decode((string) $v);
                        }
                        $dec = $chats[(string) $req['chat_id']]->decryptFile(new DecryptFileParams(
                            encrypted: parityB64Decode((string) $req['ciphertext_b64']),
                            eventB64: (string) $req['event_b64'],
                            mediaHashKey: (string) $req['media_hash_key'],
                            conversationKeys: $ckm,
                        ));
                        return ['plaintext_b64' => base64_encode($dec)];
                    })(),
                    'encrypt_reply' => [
                        'request_body' => $chats[(string) $req['chat_id']]->encryptReply(new EncryptReplyParams(
                            (string) $req['conversation_id'],
                            (string) $req['text'],
                            replyToEvent: (string) $req['reply_to_event'],
                        ))->requestBody,
                    ],
                    'encrypt_reaction' => (static function () use (&$chats, $req): array {
                        $c = $chats[(string) $req['chat_id']];
                        $rp = new EncryptReactionParams((string) $req['emoji'], targetEvent: (string) $req['target_event']);
                        $p = !empty($req['add']) ? $c->encryptAddReaction($rp) : $c->encryptRemoveReaction($rp);
                        return ['request_body' => $p->requestBody];
                    })(),
                    'encrypt_edit' => [
                        'request_body' => $chats[(string) $req['chat_id']]->encryptEdit(new EncryptEditParams(
                            (string) $req['text'],
                            targetEvent: (string) $req['target_event'],
                        ))->requestBody,
                    ],
                    'prepare_message_delete' => [
                        'request_body' => $chats[(string) $req['chat_id']]->prepareMessageDelete(new MessageDeleteParams(
                            (string) $req['conversation_id'],
                            $req['sequence_ids'],
                            (bool) $req['delete_for_all'],
                            senderId: isset($req['sender_id']) ? (string) $req['sender_id'] : null,
                        ))->requestBody,
                    ],
                    'prepare_conversation_archive' => [
                        'request_body' => $chats[(string) $req['chat_id']]->prepareConversationArchive(new ConversationArchiveParams(
                            (string) $req['conversation_id'],
                            (bool) $req['archived'],
                            senderId: isset($req['sender_id']) ? (string) $req['sender_id'] : null,
                        ))->requestBody,
                    ],
                    'prepare_message_ttl_change' => [
                        'request_body' => $chats[(string) $req['chat_id']]->prepareMessageTtlChange(new MessageTtlChangeParams(
                            (string) $req['conversation_id'],
                            (int) $req['ttl_msec'],
                            senderId: isset($req['sender_id']) ? (string) $req['sender_id'] : null,
                        ))->requestBody,
                    ],
                    'prepare_message_ttl_remove' => [
                        'request_body' => $chats[(string) $req['chat_id']]->prepareMessageTtlRemove(new MessageTtlRemoveParams(
                            (string) $req['conversation_id'],
                            senderId: isset($req['sender_id']) ? (string) $req['sender_id'] : null,
                        ))->requestBody,
                    ],
                    'prepare_screen_capture' => [
                        'request_body' => $chats[(string) $req['chat_id']]->prepareScreenCapture(new ScreenCaptureParams(
                            (string) $req['conversation_id'],
                            phpScreenCaptureEnum((string) $req['change']),
                            senderId: isset($req['sender_id']) ? (string) $req['sender_id'] : null,
                        ))->requestBody,
                    ],
                    'prepare_conversation_mute' => [
                        'request_body' => $chats[(string) $req['chat_id']]->prepareConversationMute(new ConversationMuteParams(
                            (string) $req['conversation_id'],
                            (bool) $req['muted'],
                            senderId: isset($req['sender_id']) ? (string) $req['sender_id'] : null,
                        ))->requestBody,
                    ],
                    'prepare_mark_conversation_read' => [
                        'request_body' => $chats[(string) $req['chat_id']]->prepareMarkConversationRead(new MarkConversationReadParams(
                            (string) $req['conversation_id'],
                            (string) $req['seen_until_sequence_id'],
                            senderId: isset($req['sender_id']) ? (string) $req['sender_id'] : null,
                        ))->requestBody,
                    ],
                    'prepare_conversation_delete' => [
                        'request_body' => $chats[(string) $req['chat_id']]->prepareConversationDelete(new ConversationDeleteParams(
                            (string) $req['conversation_id'],
                            senderId: isset($req['sender_id']) ? (string) $req['sender_id'] : null,
                        ))->requestBody,
                    ],
                    'prepare_group_create' => (static function () use (&$chats, $req): array {
                        $p = $chats[(string) $req['chat_id']]->prepareGroupCreate(new GroupCreateParams(
                            conversationId: (string) $req['conversation_id'],
                            memberIds: $req['member_ids'],
                            adminIds: $req['admin_ids'],
                            senderId: isset($req['sender_id']) ? (string) $req['sender_id'] : null,
                            title: isset($req['title']) ? (string) $req['title'] : null,
                        ));
                        return [
                            'request_body' => $p->requestBody,
                            'conversation_key_b64' => base64_encode($p->conversationKey),
                            'conversation_key_version' => $p->conversationKeyVersion,
                        ];
                    })(),
                    'prepare_group_title_change' => [
                        'request_body' => $chats[(string) $req['chat_id']]->prepareGroupTitleChange(new GroupTitleChangeParams(
                            (string) $req['conversation_id'],
                            (string) $req['new_title'],
                            senderId: isset($req['sender_id']) ? (string) $req['sender_id'] : null,
                            conversationKey: !empty($req['conversation_key_b64']) ? parityB64Decode((string) $req['conversation_key_b64']) : null,
                            conversationKeyVersion: isset($req['conversation_key_version']) ? (string) $req['conversation_key_version'] : null,
                        ))->requestBody,
                    ],
                    'prepare_group_description_change' => [
                        'request_body' => $chats[(string) $req['chat_id']]->prepareGroupDescriptionChange(new GroupDescriptionChangeParams(
                            (string) $req['conversation_id'],
                            (string) $req['new_description'],
                            senderId: isset($req['sender_id']) ? (string) $req['sender_id'] : null,
                            conversationKey: !empty($req['conversation_key_b64']) ? parityB64Decode((string) $req['conversation_key_b64']) : null,
                            conversationKeyVersion: isset($req['conversation_key_version']) ? (string) $req['conversation_key_version'] : null,
                        ))->requestBody,
                    ],
                    'prepare_group_admins_add' => [
                        'request_body' => $chats[(string) $req['chat_id']]->prepareGroupAdminsAdd(new GroupAdminsAddParams(
                            (string) $req['conversation_id'],
                            $req['user_ids'],
                            senderId: isset($req['sender_id']) ? (string) $req['sender_id'] : null,
                        ))->requestBody,
                    ],
                    'prepare_group_admins_remove' => [
                        'request_body' => $chats[(string) $req['chat_id']]->prepareGroupAdminsRemove(new GroupAdminsRemoveParams(
                            (string) $req['conversation_id'],
                            $req['user_ids'],
                            senderId: isset($req['sender_id']) ? (string) $req['sender_id'] : null,
                        ))->requestBody,
                    ],
                    'prepare_group_invite_enable' => [
                        'request_body' => $chats[(string) $req['chat_id']]->prepareGroupInviteEnable(new GroupInviteEnableParams(
                            (string) $req['conversation_id'],
                            (string) $req['invite_url'],
                            senderId: isset($req['sender_id']) ? (string) $req['sender_id'] : null,
                        ))->requestBody,
                    ],
                    'prepare_group_invite_disable' => [
                        'request_body' => $chats[(string) $req['chat_id']]->prepareGroupInviteDisable(new GroupInviteDisableParams(
                            (string) $req['conversation_id'],
                            senderId: isset($req['sender_id']) ? (string) $req['sender_id'] : null,
                        ))->requestBody,
                    ],
                    'prepare_group_members_remove' => (static function () use (&$chats, $req): array {
                        $p = $chats[(string) $req['chat_id']]->prepareGroupMembersRemove(new GroupMembersRemoveParams(
                            conversationId: (string) $req['conversation_id'],
                            userIds: $req['user_ids'],
                            remainingMemberIds: $req['remaining_member_ids'],
                            title: isset($req['title']) ? (string) $req['title'] : null,
                            description: isset($req['description']) ? (string) $req['description'] : null,
                            senderId: isset($req['sender_id']) ? (string) $req['sender_id'] : null,
                        ));
                        return [
                            'request_body' => $p->requestBody,
                            'conversation_key_b64' => base64_encode($p->conversationKey),
                            'conversation_key_version' => $p->conversationKeyVersion,
                        ];
                    })(),
                    'prepare_group_members_change' => (static function () use (&$chats, $req): array {
                        $p = $chats[(string) $req['chat_id']]->prepareGroupMembersChange(new GroupMembersChangeParams(
                            conversationId: (string) $req['conversation_id'],
                            newMemberIds: $req['new_member_ids'],
                            currentMemberIds: $req['current_member_ids'],
                            currentAdminIds: $req['current_admin_ids'],
                            currentPendingMemberIds: $req['current_pending_member_ids'],
                            senderId: isset($req['sender_id']) ? (string) $req['sender_id'] : null,
                            currentTitle: isset($req['current_title']) ? (string) $req['current_title'] : null,
                            currentDescription: isset($req['current_description']) ? (string) $req['current_description'] : null,
                        ));
                        return [
                            'request_body' => $p->requestBody,
                            'conversation_key_b64' => base64_encode($p->conversationKey),
                            'conversation_key_version' => $p->conversationKeyVersion,
                        ];
                    })(),
                    'prepare_group_leave' => [
                        'request_body' => $chats[(string) $req['chat_id']]->prepareGroupLeave(new GroupLeaveParams(
                            (string) $req['conversation_id'],
                            senderId: isset($req['sender_id']) ? (string) $req['sender_id'] : null,
                        ))->requestBody,
                    ],
                    'decrypt_events' => (static function () use (&$chats, $req): array {
                        $res = $chats[(string) $req['chat_id']]->decryptEvents(new DecryptEventsParams($req['events']));
                        $keysB64 = [];
                        foreach ($res->conversationKeys->keys as $k => $v) {
                            $keysB64[(string) $k] = base64_encode($v);
                        }
                        $evs = [];
                        foreach ($res->events as $item) {
                            $evs[] = ['event' => $item->event, 'original_b64' => $item->originalB64];
                        }
                        return [
                            'events' => $evs,
                            'conversation_keys' => ['keys' => $keysB64],
                            'unverified_key_changes' => $res->unverifiedKeyChanges,
                            'undecryptable_key_changes' => $res->undecryptableKeyChanges,
                            'errors' => $res->errors,
                        ];
                    })(),
                    'decrypt_event_strict' => (static function () use ($req): array {
                        $fresh = new Chat();
                        try {
                            $fresh->setRejectUnverified(true);
                            $ckm = [];
                            foreach (($req['conversation_keys'] ?? []) as $k => $v) {
                                $ckm[(string) $k] = parityB64Decode((string) $v);
                            }
                            $rejected = false;
                            $errMsg = null;
                            try {
                                $fresh->decryptEvent(new DecryptEventParams((string) $req['event_b64'], conversationKeys: $ckm ?: null));
                            } catch (VerificationException $ex) {
                                $rejected = true;
                                $errMsg = $ex->getMessage();
                            }
                            return ['rejected' => $rejected, 'error' => $errMsg];
                        } finally {
                            $fresh->close();
                        }
                    })(),
                    default => throw new \InvalidArgumentException("Unknown op: {$op}"),
                };
                fwrite(STDOUT, json_encode(['ok' => true, 'result' => $result], \JSON_THROW_ON_ERROR) . "\n");
                fflush(STDOUT);
            } catch (\Throwable $ex) {
                fwrite(STDOUT, json_encode(['ok' => false, 'error' => get_class($ex) . ': ' . $ex->getMessage()], \JSON_THROW_ON_ERROR) . "\n");
                fflush(STDOUT);
            }
        }
    } finally {
        foreach ($chats as $c) {
            $c->close();
        }
    }
}

if ($argc === 2 && $argv[1] === 'live-worker') {
    runPhpLiveWorker();
} elseif ($argc === 3 && $argv[1] === 'write') {
    writeParityBundle($argv[2]);
} elseif ($argc === 3 && $argv[1] === 'verify') {
    verifyParityBundle($argv[2]);
} else {
    fwrite(STDERR, "Usage: php_parity.php <write|verify> <path> | live-worker\n");
    exit(2);
}
