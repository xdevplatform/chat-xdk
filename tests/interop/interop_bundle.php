#!/usr/bin/env php
<?php

declare(strict_types=1);

/**
 * Produce and verify cross-edition interop bundles using the PHP binding.
 *
 * Compatible with tests/interop/interop_bundle.py, tests/interop/interop_bundle.mjs,
 * and Go's TestCrossArchAndEditionInterop, plus connected-app interop fields.
 *
 * Usage:
 *   php tests/interop/interop_bundle.php write <out.json>
 *   php tests/interop/interop_bundle.php verify <in.json> [...]
 */

require_once dirname(__DIR__, 2) . '/crates/php/tests/bootstrap.php';

use XDevPlatform\ChatXdk\AttachmentDescriptor;
use XDevPlatform\ChatXdk\Chat;
use XDevPlatform\ChatXdk\ChatXdkUtilities;
use XDevPlatform\ChatXdk\ConnectedApp;
use XDevPlatform\ChatXdk\ConversationKeyChangeParams;
use XDevPlatform\ChatXdk\DecryptEventParams;
use XDevPlatform\ChatXdk\DecryptEventsParams;
use XDevPlatform\ChatXdk\DecryptFileParams;
use XDevPlatform\ChatXdk\DecryptFileWithKeyParams;
use XDevPlatform\ChatXdk\EncryptFileParams;
use XDevPlatform\ChatXdk\EncryptFileWithKeyParams;
use XDevPlatform\ChatXdk\EncryptMessageParams;
use XDevPlatform\ChatXdk\EncryptReplyParams;
use XDevPlatform\ChatXdk\FileEncryptorParams;
use XDevPlatform\ChatXdk\ImportKeysParams;
use XDevPlatform\ChatXdk\PublicKeyInput;
use XDevPlatform\ChatXdk\PublicKeyRecord;
use XDevPlatform\ChatXdk\SetIdentityParams;
use XDevPlatform\ChatXdk\Tests\TestHelper;

const ENFORCED_SEQUENCE = '2100000000000000000';

/**
 * @return array<string, mixed>
 */
function produceBundle(string $producer): array
{
    $aliceId = '7301';
    $bobId = '7302';
    $keyVersion = '1';
    $mediaHashKey = 'cross-edition-php-media-1';
    $messageText = 'Hello from PHP — café 🔐';
    $replyText = 'Threaded reply from PHP';

    $alice = new Chat();
    $bob = new Chat();
    $appOwner = new Chat();
    try {
        $aliceReg = $alice->generateKeypairs()->publicKey;
        $alice->setIdentity(new SetIdentityParams($aliceId, $keyVersion));
        $alice->setCacheKeys(true);

        $bobReg = $bob->generateKeypairs()->publicKey;
        $bobExported = $bob->exportKeys();
        if (strlen($bobExported) !== 64) {
            throw new \RuntimeException('Expected 64-byte exported keys');
        }

        $prepared = $alice->prepareConversationKeyChange(new ConversationKeyChangeParams(
            publicKeys: [
                new PublicKeyInput($aliceId, $aliceReg->publicKey, $keyVersion),
                new PublicKeyInput($bobId, $bobReg->publicKey, $keyVersion),
            ],
        ));
        $bobEntry = null;
        foreach ($prepared->conversationParticipantKeys as $k) {
            if ($k->userId === $bobId) {
                $bobEntry = $k;
                break;
            }
        }
        if ($bobEntry === null) {
            throw new \RuntimeException('Missing Bob participant key');
        }

        $keyChangeEvent = TestHelper::deliverAction(
            $prepared->actionSignatures[0],
            $aliceId,
            $prepared->conversationId,
            ENFORCED_SEQUENCE,
        );

        $mediaPlaintext = '';
        for ($i = 0; $i < 4096; $i++) {
            $mediaPlaintext .= chr(($i * 37 + 13) & 0xFF);
        }
        $encSize = ChatXdkUtilities::encryptedFileSize(strlen($mediaPlaintext));
        $mediaSha = base64_encode(hash('sha256', $mediaPlaintext, true));

        $msgPayload = $alice->encryptMessage(new EncryptMessageParams(
            conversationId: $prepared->conversationId,
            text: $messageText,
            attachments: [
                AttachmentDescriptor::media(
                    mediaHashKey: $mediaHashKey,
                    width: 640,
                    height: 480,
                    filesizeBytes: $encSize,
                    filename: 'sample.bin',
                    mediaType: 5,
                    plaintextSha256: $mediaSha,
                ),
            ],
        ));
        $msgEvent = TestHelper::deliverEvent($msgPayload->eventB64, '2100000000000000002');

        $mediaEncryptedWhole = $alice->encryptFile(new EncryptFileParams(
            file: $mediaPlaintext,
            eventB64: $msgPayload->eventB64,
            mediaHashKey: $mediaHashKey,
        ));

        $enc = $alice->fileEncryptor(new FileEncryptorParams($msgPayload->eventB64, $mediaHashKey));
        $mediaEncryptedChunked = '';
        try {
            foreach (str_split($mediaPlaintext, 513) as $chunk) {
                $mediaEncryptedChunked .= $enc->push($chunk);
            }
            $mediaEncryptedChunked .= $enc->finish();
        } finally {
            $enc->close();
        }

        $standaloneKey = '';
        for ($i = 0; $i < 32; $i++) {
            $standaloneKey .= chr(0xA0 + $i);
        }
        $standaloneEncrypted = $alice->encryptFileWithKey(new EncryptFileWithKeyParams(
            file: $mediaPlaintext,
            key: $standaloneKey,
        ));

        $replyPayload = $alice->encryptReply(new EncryptReplyParams(
            conversationId: $prepared->conversationId,
            text: $replyText,
            replyToEvent: $msgEvent,
        ));
        $replyEvent = TestHelper::deliverEvent($replyPayload->eventB64, '2100000000000000003');

        $signedData = 'cross-edition-php-signature-v1';
        $signature = $alice->sign($signedData);

        // Connected-app interop section (appOwner acts on behalf of Alice in 1:1 with Bob).
        $appOwnerId = '7399';
        $clientAppId = '884422';
        $appReg = $appOwner->generateKeypairs()->publicKey;
        $appOwner->setIdentity(new SetIdentityParams($appOwnerId, $keyVersion, $clientAppId));
        $appOwner->setCacheKeys(true);

        $connectedApp = new ConnectedApp(
            clientAppId: $clientAppId,
            ownerId: $appOwnerId,
            publicKey: $appReg->publicKey,
            publicKeyVersion: $keyVersion,
            signingPublicKey: $appReg->signingPublicKey,
            identityPublicKeySignature: $appReg->identityPublicKeySignature,
        );
        $aliceRecWithApp = new PublicKeyRecord(
            publicKeyVersion: $keyVersion,
            publicKey: $aliceReg->publicKey,
            signingPublicKey: $aliceReg->signingPublicKey,
            identityPublicKeySignature: $aliceReg->identityPublicKeySignature,
            connectedApps: [$connectedApp],
        );
        $bobRec = new PublicKeyRecord(
            publicKeyVersion: $keyVersion,
            publicKey: $bobReg->publicKey,
            signingPublicKey: $bobReg->signingPublicKey,
            identityPublicKeySignature: $bobReg->identityPublicKeySignature,
        );
        $appOwner->addPublicKeys([
            $aliceId => [$aliceRecWithApp],
            $bobId => [$bobRec],
        ]);
        $caKc = $appOwner->prepareConversationKeyChange(new ConversationKeyChangeParams(
            conversationId: "{$aliceId}:{$bobId}",
        ));
        $caKcEvent = TestHelper::deliverAction($caKc->actionSignatures[0], $aliceId, $caKc->conversationId, '2100000000000000010');
        $caText = 'Connected-app message from PHP';
        $caMsg = $appOwner->encryptMessage(new EncryptMessageParams($caKc->conversationId, $caText));
        $caMsgEvent = TestHelper::deliverEvent($caMsg->eventB64, '2100000000000000011');

        return [
            'producer' => $producer,
            'alice_user_id' => $aliceId,
            'bob_user_id' => $bobId,
            'key_version' => $keyVersion,
            'conversation_id' => $prepared->conversationId,
            'bob_private_keys_b64' => base64_encode($bobExported),
            'alice_public_key_record' => [
                'public_key_version' => $keyVersion,
                'public_key' => $aliceReg->publicKey,
                'signing_public_key' => $aliceReg->signingPublicKey,
                'identity_public_key_signature' => $aliceReg->identityPublicKeySignature,
            ],
            'key_change_event_b64' => $keyChangeEvent,
            'encrypted_conversation_key_for_bob' => $bobEntry->encryptedConversationKey,
            'conversation_key_version' => $prepared->conversationKeyVersion,
            'message_event_b64' => $msgEvent,
            'message_text' => $messageText,
            'reply_event_b64' => $replyEvent,
            'reply_text' => $replyText,
            'media_hash_key' => $mediaHashKey,
            'media_plaintext_b64' => base64_encode($mediaPlaintext),
            'media_encrypted_whole_b64' => base64_encode($mediaEncryptedWhole),
            'media_encrypted_chunked_b64' => base64_encode($mediaEncryptedChunked),
            'standalone_file_key_b64' => base64_encode($standaloneKey),
            'standalone_file_encrypted_b64' => base64_encode($standaloneEncrypted),
            'signed_data_b64' => base64_encode($signedData),
            'signature_b64' => base64_encode($signature),
            'connected_app' => [
                'client_app_id' => $clientAppId,
                'alice_public_key_record' => $aliceRecWithApp->toArray(),
                'bob_public_key_record' => $bobRec->toArray(),
                'key_change_event_b64' => $caKcEvent,
                'message_event_b64' => $caMsgEvent,
                'message_text' => $caText,
            ],
        ];
    } finally {
        $alice->close();
        $bob->close();
        $appOwner->close();
    }
}

/**
 * @param array<string, mixed> $bundle
 */
function verifyBundle(array $bundle): void
{
    $producer = (string) $bundle['producer'];
    $bob = new Chat();
    try {
        $bobKeys = base64_decode((string) $bundle['bob_private_keys_b64'], true);
        if (!is_string($bobKeys)) {
            throw new \RuntimeException("[{$producer}] invalid bob_private_keys_b64");
        }
        $bob->importKeys(new ImportKeysParams($bobKeys, signingKeyVersion: (string) $bundle['key_version']));
        if ($bob->exportKeys() !== $bobKeys) {
            throw new \RuntimeException("[{$producer}] exportKeys round-trip mismatch");
        }
        $bob->setIdentity(new SetIdentityParams((string) $bundle['bob_user_id'], (string) $bundle['key_version']));
        $bob->setCacheKeys(true);

        $rec = $bundle['alice_public_key_record'];
        if (!$bob->verifyKeyBinding($rec['public_key'], $rec['signing_public_key'], $rec['identity_public_key_signature'])) {
            throw new \RuntimeException("[{$producer}] key binding failed");
        }
        if (!$bob->verify(
            $rec['signing_public_key'],
            (string) base64_decode((string) $bundle['signature_b64'], true),
            (string) base64_decode((string) $bundle['signed_data_b64'], true),
        )) {
            throw new \RuntimeException("[{$producer}] signature verify failed");
        }

        $unwrapped = $bob->decryptConversationKey((string) $bundle['encrypted_conversation_key_for_bob']);
        if (strlen($unwrapped) !== 32) {
            throw new \RuntimeException("[{$producer}] expected 32-byte unwrapped key");
        }

        $bob->addPublicKeys([(string) $bundle['alice_user_id'] => [$rec]]);
        $batch = $bob->decryptEvents(new DecryptEventsParams([
            (string) $bundle['key_change_event_b64'],
            (string) $bundle['message_event_b64'],
            (string) $bundle['reply_event_b64'],
        ]));
        if ($batch->errors !== []) {
            throw new \RuntimeException("[{$producer}] batch errors: " . json_encode($batch->errors));
        }
        if ($batch->conversationKeys->latestVersion !== (string) $bundle['conversation_key_version']) {
            throw new \RuntimeException("[{$producer}] latestVersion mismatch");
        }
        if (($batch->conversationKeys->keys[(string) $bundle['conversation_key_version']] ?? null) !== $unwrapped) {
            throw new \RuntimeException("[{$producer}] extracted key mismatch");
        }

        $msgs = [];
        foreach ($batch->events as $row) {
            if (($row->event['type'] ?? null) === 'Message') {
                $msgs[] = $row->event;
            }
        }
        if (count($msgs) !== 2 || !$msgs[0]['verified'] || !$msgs[1]['verified']) {
            throw new \RuntimeException("[{$producer}] expected 2 verified messages");
        }
        if ($msgs[0]['content']['text'] !== $bundle['message_text'] || $msgs[1]['content']['text'] !== $bundle['reply_text']) {
            throw new \RuntimeException("[{$producer}] decrypted message text mismatch");
        }

        $single = $bob->decryptEvent(new DecryptEventParams((string) $bundle['message_event_b64']));
        if (!$single['verified'] || $single['content']['text'] !== $bundle['message_text']) {
            throw new \RuntimeException("[{$producer}] single decrypt mismatch");
        }

        $expectedMedia = (string) base64_decode((string) $bundle['media_plaintext_b64'], true);
        $decWhole = $bob->decryptFile(new DecryptFileParams(
            encrypted: (string) base64_decode((string) $bundle['media_encrypted_whole_b64'], true),
            eventB64: (string) $bundle['message_event_b64'],
            mediaHashKey: (string) $bundle['media_hash_key'],
        ));
        if ($decWhole !== $expectedMedia) {
            throw new \RuntimeException("[{$producer}] whole media decrypt mismatch");
        }

        if (!empty($bundle['media_encrypted_chunked_b64'])) {
            $decChunked = $bob->decryptFile(new DecryptFileParams(
                encrypted: (string) base64_decode((string) $bundle['media_encrypted_chunked_b64'], true),
                eventB64: (string) $bundle['message_event_b64'],
                mediaHashKey: (string) $bundle['media_hash_key'],
            ));
            if ($decChunked !== $expectedMedia) {
                throw new \RuntimeException("[{$producer}] chunked media decrypt mismatch");
            }
        }

        $decStandalone = $bob->decryptFileWithKey(new DecryptFileWithKeyParams(
            encrypted: (string) base64_decode((string) $bundle['standalone_file_encrypted_b64'], true),
            key: (string) base64_decode((string) $bundle['standalone_file_key_b64'], true),
        ));
        if ($decStandalone !== $expectedMedia) {
            throw new \RuntimeException("[{$producer}] standalone file decrypt mismatch");
        }

        // Verify connected-app section if present.
        if (isset($bundle['connected_app']) && is_array($bundle['connected_app'])) {
            $ca = $bundle['connected_app'];
            $bob->addPublicKeys([
                (string) $bundle['alice_user_id'] => [$ca['alice_public_key_record']],
            ]);
            $caBatch = $bob->decryptEvents(new DecryptEventsParams([
                (string) $ca['key_change_event_b64'],
                (string) $ca['message_event_b64'],
            ]));
            if ($caBatch->errors !== []) {
                throw new \RuntimeException("[{$producer}] connected-app batch errors: " . json_encode($caBatch->errors));
            }
            if (!$caBatch->events[0]->event['verified'] || !$caBatch->events[1]->event['verified']) {
                throw new \RuntimeException("[{$producer}] connected-app events not verified");
            }
            if ($caBatch->events[1]->event['content']['text'] !== $ca['message_text']) {
                throw new \RuntimeException("[{$producer}] connected-app text mismatch");
            }
        }
    } finally {
        $bob->close();
    }
}

if ($argc < 3 || !in_array($argv[1], ['write', 'verify'], true)) {
    fwrite(STDERR, "usage: interop_bundle.php {write <out.json> | verify <in.json> [...]}\n");
    exit(2);
}

if ($argv[1] === 'write') {
    $outPath = $argv[2];
    $producer = getenv('CHAT_XDK_INTEROP_PRODUCER') ?: 'php';
    $bundle = produceBundle($producer);
    verifyBundle($bundle);
    $dir = dirname($outPath);
    if ($dir !== '' && !is_dir($dir)) {
        mkdir($dir, 0755, true);
    }
    file_put_contents($outPath, json_encode($bundle, \JSON_PRETTY_PRINT | \JSON_THROW_ON_ERROR));
    fwrite(STDOUT, "php: wrote and self-verified {$outPath} ({$bundle['producer']})\n");
    exit(0);
}

foreach (array_slice($argv, 2) as $path) {
    $raw = file_get_contents($path);
    if ($raw === false) {
        fwrite(STDERR, "Failed to read {$path}\n");
        exit(1);
    }
    /** @var array<string, mixed> $bundle */
    $bundle = json_decode($raw, true, 512, \JSON_THROW_ON_ERROR);
    verifyBundle($bundle);
    fwrite(STDOUT, "php: verified {$path} from {$bundle['producer']}\n");
}
