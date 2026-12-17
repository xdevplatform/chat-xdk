<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk\Tests;

use XDevPlatform\ChatXdk\DecryptEventsParams;
use XDevPlatform\ChatXdk\SigningKeyEntry;
use XDevPlatform\ChatXdk\UndecryptableKeyChangeReason;
use XDevPlatform\ChatXdk\UnverifiedKeyChangeReason;

final class KeyChangeSignerTest extends TestCase
{
    public function testMissingSigningKeyReportsUnverifiedKeyChangeAndDropsKey(): void
    {
        $alice = new Party('7001', setIdentity: true);
        $bob = new Party('7002', setIdentity: true);
        try {
            $kc = new KeyChange($alice, [$alice, $bob], '7001:7002');
            $msg = TestHelper::sentMessage($alice, '7001:7002', $kc, 'secret', sequenceId: '2100000000000000001');

            $batch = $bob->chat->decryptEvents(new DecryptEventsParams(events: [$kc->eventB64, $msg]));
            $this->assertArrayHasKey('0', $batch->unverifiedKeyChanges);
            $this->assertSame(UnverifiedKeyChangeReason::MissingSigningKey, $batch->unverifiedKeyChanges['0']->reason);
            $this->assertTrue($batch->unverifiedKeyChanges['0']->keyDropped);
            $this->assertArrayHasKey('0', $batch->missingSigningKeys);
            $this->assertSame('7001', $batch->missingSigningKeys['0']->userId);
            $this->assertArrayHasKey('1', $batch->errors);
        } finally {
            $alice->close();
            $bob->close();
        }
    }

    public function testRejectedSigningKeyIsReported(): void
    {
        $alice = new Party('7011', setIdentity: true);
        $bob = new Party('7012', setIdentity: true);
        $mallory = new Party('7013', setIdentity: true);
        try {
            $kc = new KeyChange($alice, [$alice, $bob], '7011:7012');
            $badBinding = new SigningKeyEntry(
                userId: $alice->userId,
                publicKeyVersion: $alice->keyVersion,
                publicKey: $mallory->reg->signingPublicKey,
                identityPublicKey: $alice->reg->publicKey,
                identityPublicKeySignature: $alice->reg->identityPublicKeySignature,
            );
            $batch = $bob->chat->decryptEvents(new DecryptEventsParams(
                events: [$kc->eventB64],
                signingKeys: [$badBinding],
            ));
            $this->assertArrayHasKey('0', $batch->rejectedSigningKeys);
            $this->assertSame('7011', $batch->rejectedSigningKeys['0']->userId);
            $this->assertArrayHasKey('0', $batch->unverifiedKeyChanges);
            $this->assertSame(UnverifiedKeyChangeReason::RejectedSigningKey, $batch->unverifiedKeyChanges['0']->reason);
        } finally {
            $alice->close();
            $bob->close();
            $mallory->close();
        }
    }

    public function testUndecryptableKeyChangeNotARecipientAndLocked(): void
    {
        $alice = new Party('7021', setIdentity: true);
        $bob = new Party('7022', setIdentity: true);
        $outsider = new Party('7023', setIdentity: true);
        try {
            $kc = new KeyChange($alice, [$alice, $bob], '7021:7022');

            $batch = $outsider->chat->decryptEvents(new DecryptEventsParams(
                events: [$kc->eventB64],
                signingKeys: [$alice->signingKey()],
            ));
            $this->assertArrayHasKey('0', $batch->undecryptableKeyChanges);
            $this->assertSame(UndecryptableKeyChangeReason::NotARecipient, $batch->undecryptableKeyChanges['0']->reason);

            $bob->chat->lock();
            $lockedBatch = $bob->chat->decryptEvents(new DecryptEventsParams(
                events: [$kc->eventB64],
                signingKeys: [$alice->signingKey()],
            ));
            $this->assertArrayHasKey('0', $lockedBatch->undecryptableKeyChanges);
            $this->assertSame(UndecryptableKeyChangeReason::Locked, $lockedBatch->undecryptableKeyChanges['0']->reason);
        } finally {
            $alice->close();
            $bob->close();
            $outsider->close();
        }
    }
}
