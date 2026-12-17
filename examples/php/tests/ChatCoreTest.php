<?php

declare(strict_types=1);

$sdkDir = dirname(__DIR__, 3) . '/crates/php/src';
spl_autoload_register(static function (string $class) use ($sdkDir): void {
    $prefixes = [
        'XDevPlatform\\ChatXdk\\' => $sdkDir . '/',
        'ChatBot\\' => dirname(__DIR__) . '/src/',
    ];
    foreach ($prefixes as $prefix => $dir) {
        if (str_starts_with($class, $prefix)) {
            $rel = str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';
            $file = $dir . $rel;
            if (is_file($file)) {
                require_once $file;
                return;
            }
        }
    }
});
require_once dirname(__DIR__) . '/src/MultiUser.php';

use ChatBot\ChatCore;
use ChatBot\SharedPublicKeys;
use ChatBot\UserChats;
use XDevPlatform\ChatXdk\ActionSignature;
use XDevPlatform\ChatXdk\Chat;
use XDevPlatform\ChatXdk\ChatXdkUtilities;
use XDevPlatform\ChatXdk\ConversationKeyRecord;
use XDevPlatform\ChatXdk\Internal\FeatureFetch;
use XDevPlatform\ChatXdk\PublicKeyInput;
use XDevPlatform\ChatXdk\SendProblem;
use XDevPlatform\ChatXdk\SendRecoveryAction;

FeatureFetch::setDefaultEndpoint('http://127.0.0.1:1/unreachable');

function assertEq(mixed $expected, mixed $actual, string $msg = ''): void
{
    if ($expected !== $actual) {
        throw new \RuntimeException(
            ($msg !== '' ? "{$msg}: " : '')
            . 'expected ' . var_export($expected, true)
            . ', got ' . var_export($actual, true)
        );
    }
}

function assertTrue(bool $cond, string $msg = ''): void
{
    if (!$cond) {
        throw new \RuntimeException($msg !== '' ? $msg : 'assertion failed');
    }
}

function writeThriftStr(string $buf, int $fieldId, string $val): string
{
    return $buf . pack('CnN', 11, $fieldId, strlen($val)) . $val;
}

function b64Decode(string $str): string
{
    $pad = (4 - (strlen($str) % 4)) % 4;
    $raw = base64_decode($pad === 0 ? $str : $str . str_repeat('=', $pad), true);
    assertTrue($raw !== false, 'valid base64');
    return $raw;
}

function deliveredEvent(string $eventB64, string $sequenceId): string
{
    $buf = writeThriftStr('', 1, $sequenceId) . b64Decode($eventB64);
    return ChatXdkUtilities::bytesToBase64($buf);
}

function deliveredAction(ActionSignature $action, string $senderId, string $conversationId, string $sequenceId): string
{
    $sig = $action->messageEventSignature;
    $sigBuf = '';
    $sigBuf = writeThriftStr($sigBuf, 1, $sig->signature);
    $sigBuf = writeThriftStr($sigBuf, 2, $sig->publicKeyVersion);
    $sigBuf = writeThriftStr($sigBuf, 3, $sig->signatureVersion);
    $sigBuf .= "\x00";

    $evt = '';
    $evt = writeThriftStr($evt, 1, $sequenceId);
    $evt = writeThriftStr($evt, 2, $action->messageId);
    $evt = writeThriftStr($evt, 3, $senderId);
    $evt = writeThriftStr($evt, 4, $conversationId);
    $evt .= pack('Cn', 12, 7) . b64Decode($action->encodedMessageEventDetail);
    $evt .= pack('Cn', 12, 9) . $sigBuf;
    $evt .= "\x00";

    return ChatXdkUtilities::bytesToBase64($evt);
}

/**
 * @return array{user_id: string, keys_b64: string, record: array<string, string>, public_key: PublicKeyInput}
 */
function createUser(string $userId): array
{
    $chat = new Chat();
    try {
        $reg = $chat->generateKeypairs()->publicKey;
        $keysB64 = ChatXdkUtilities::bytesToBase64($chat->exportKeys());
    } finally {
        $chat->close();
    }
    return [
        'user_id' => $userId,
        'keys_b64' => $keysB64,
        'record' => [
            'public_key_version' => '1',
            'public_key' => $reg->publicKey,
            'signing_public_key' => $reg->signingPublicKey,
            'identity_public_key_signature' => $reg->identityPublicKeySignature,
        ],
        'public_key' => new PublicKeyInput(
            userId: $userId,
            identityPublicKey: $reg->publicKey,
            publicKeyVersion: '1',
        ),
    ];
}

// 1. Round-trip batch, single decrypt, reply, and archive signatures.
$alice = createUser('1001');
$bob = createUser('2002');
$directory = ['1001' => [$alice['record']], '2002' => [$bob['record']]];

$aliceCore = new ChatCore();
$bobCore = new ChatCore();
try {
    $aliceCore->loadKeys($alice['keys_b64'], '1');
    $aliceCore->setIdentity('1001');
    $aliceCore->fetchPublicKeysWith(static fn (string $uid): ?array => $directory[$uid] ?? null);

    $bobCore->loadKeys($bob['keys_b64'], '1');
    $bobCore->setIdentity('2002');
    $bobCore->fetchPublicKeysWith(static fn (string $uid): ?array => $directory[$uid] ?? null);

    $kc = $aliceCore->prepareConversationKeyChange(conversationId: '2002');
    assertEq('1001:2002', $kc->conversationId);
    $kcEvent = deliveredAction($kc->actionSignatures[0], '1001', $kc->conversationId, '2100000000000000000');

    $sent = $aliceCore->encryptMessage($kc->conversationId, 'hello bob');
    $sentDelivered = deliveredEvent($sent->eventB64, '2100000000000000001');
    $batch = $bobCore->decryptEvents([$kcEvent, $sentDelivered]);
    assertEq([], $batch->errors);

    $msgs = array_values(array_filter(
        $batch->events,
        static fn ($e): bool => ($e->event['type'] ?? null) === 'Message',
    ));
    assertEq(['hello bob'], array_map(static fn ($m) => $m->event['content']['text'], $msgs));

    $reply = $bobCore->encryptReply($kc->conversationId, 'hi alice', $sentDelivered);
    $aliceBatch = $aliceCore->decryptEvents([$reply->eventB64]);
    assertEq([], $aliceBatch->errors);
    $single = $aliceCore->decryptEvent($reply->eventB64);
    assertEq('hi alice', $single['content']['text']);
    assertEq(true, $single['verified']);

    $arch = $aliceCore->prepareConversationArchive($kc->conversationId, true)->actionSignatures[0];
    $archPayload = "ConversationMetadataChangeEvent.ArchiveConversation,{$arch->messageId},1001,{$kc->conversationId},signature_version=10";
    assertTrue($aliceCore->verify(
        $arch->messageEventSignature->signingPublicKey,
        b64Decode($arch->messageEventSignature->signature),
        $archPayload,
    ));

    $unarch = $aliceCore->prepareConversationArchive($kc->conversationId, false)->actionSignatures[0];
    $unarchPayload = "ConversationMetadataChangeEvent.UnarchiveConversation,{$unarch->messageId},1001,{$kc->conversationId},signature_version=10";
    assertTrue($aliceCore->verify(
        $unarch->messageEventSignature->signingPublicKey,
        b64Decode($unarch->messageEventSignature->signature),
        $unarchPayload,
    ));
} finally {
    $aliceCore->close();
    $bobCore->close();
}

// 2. SharedPublicKeys caches, drops failures, and expires.
$now = 100.0;
$calls = 0;
$failNext = false;
$shared = new SharedPublicKeys(
    static function (string $uid) use (&$calls, &$failNext): array {
        $calls++;
        if ($failNext) {
            throw new \RuntimeException('transient error');
        }
        return [['public_key_version' => '1', 'user_id' => $uid]];
    },
    ttlSeconds: 60.0,
    clock: static function () use (&$now): float {
        return $now;
    },
);

$r1 = $shared->resolve(['1001']);
$r2 = $shared->resolve(['1001']);
assertEq($r1, $r2);
assertEq(1, $calls);

$now += 61.0;
$shared->resolve(['1001']);
assertEq(2, $calls);

$failNext = true;
assertEq([], $shared->resolve(['2002']));
assertEq(3, $calls);
$failNext = false;
assertTrue($shared->resolve(['2002']) !== []);
assertEq(4, $calls);

// 3. UserChats shares one ChatCore per user and one resolver.
$fetchCount = 0;
$sharedDir = new SharedPublicKeys(static function (string $uid) use (&$fetchCount, $directory): ?array {
    $fetchCount++;
    return $directory[$uid] ?? null;
});
$chats = new UserChats($sharedDir->resolve(...));
try {
    $c1 = $chats->chatFor('1001', $alice['keys_b64'], '1');
    $c2 = $chats->chatFor('1001', $alice['keys_b64'], '1');
    assertTrue($c1 === $c2);

    $cBob = $chats->chatFor('2002', $bob['keys_b64'], '1');
    $kc = $c1->prepareConversationKeyChange(conversationId: '2002');
    assertEq(2, $fetchCount);

    $kcEv = deliveredAction($kc->actionSignatures[0], '1001', $kc->conversationId, '2100000000000000000');
    $batch = $cBob->decryptEvents([$kcEv]);
    assertEq([], $batch->errors);
    assertEq(2, $fetchCount);

    $chats->close('1001');
    $c3 = $chats->chatFor('1001', $alice['keys_b64'], '1');
    assertTrue($c1 !== $c3);
} finally {
    $chats->closeAll();
}

// 4. Sender-only cold cache and send recovery pass REST and group IDs.
$u100 = createUser('100');
$u200 = createUser('200');
$core100 = new ChatCore();
$core200 = new ChatCore();
try {
    $core100->loadKeys($u100['keys_b64'], '1');
    $core100->setIdentity('100');
    $core200->loadKeys($u200['keys_b64'], '1');
    $core200->setIdentity('200');

    $makeRecord = static function (ChatCore $signerCore, string $signerId, array $members, string $convId): array {
        $prep = $signerCore->prepareConversationKeyChange(
            conversationId: $convId,
            publicKeys: array_map(static fn (array $m): PublicKeyInput => $m['public_key'], $members),
        );
        $encoded = deliveredAction($prep->actionSignatures[0], $signerId, $convId, '2100000000000000000');
        return [
            $prep->conversationKeyVersion,
            new ConversationKeyRecord(
                keyVersion: $prep->conversationKeyVersion,
                conversationId: $convId,
                encodedEvent: $encoded,
            ),
        ];
    };

    [, $dm1] = $makeRecord($core200, '200', [$u100, $u200], '100:200');
    usleep(10_000);
    [$dm2Ver, $dm2] = $makeRecord($core200, '200', [$u100, $u200], '100:200');
    [, $group1] = $makeRecord($core200, '200', [$u100, $u200], 'g900');

    $dir2 = ['100' => [$u100['record']], '200' => [$u200['record']]];
    $latestDm = $dm1;
    $asked = [];

    $core100->fetchPublicKeysWith(static fn (string $uid): array => $dir2[$uid] ?? []);
    $core100->fetchConversationKeysWith(static function (string $convId, array $versions) use (&$asked, &$latestDm, $group1): array {
        $asked[] = [$convId, $versions];
        if ($convId === '100-200') {
            return [$latestDm];
        }
        if ($convId === 'g900') {
            return [$group1];
        }
        return [];
    });

    $sent = $core100->encryptMessage('100:200', 'sender-only hello');
    assertEq([['100-200', []]], $asked);

    $core200->fetchPublicKeysWith(static fn (string $uid): array => $dir2[$uid] ?? []);
    $core200->fetchConversationKeysWith(static fn (string $convId, array $v): array => $convId === '100-200' ? [$dm1] : []);
    $bobDec = $core200->decryptEvents([deliveredEvent($sent->eventB64, '2100000000000000001')]);
    assertEq([], $bobDec->errors);
    assertEq(1, count($bobDec->events));
    assertEq('100:200', $bobDec->events[0]->event['conversation_id']);
    assertEq('sender-only hello', $bobDec->events[0]->event['content']['text']);

    $asked = [];
    $core100->setCacheKeys(false);
    $core100->setCacheKeys(true);
    $groupSent = $core100->encryptMessage('g900', 'group hello');
    assertTrue($groupSent->eventB64 !== '');
    assertEq([['g900', []]], $asked);

    $asked = [];
    $latestDm = $dm2;
    $recovery = $core100->recoverSend('100:200', SendProblem::ConversationKeyOutOfDate);
    assertEq(SendRecoveryAction::Reencrypt, $recovery->action);
    assertEq($dm2Ver, $recovery->conversationKeyVersion);
    assertEq([['100-200', []]], $asked);
} finally {
    $core100->close();
    $core200->close();
}

fwrite(STDOUT, "PHP example offline tests passed (4/4)\n");
