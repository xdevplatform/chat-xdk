<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk\Tests;

use XDevPlatform\ChatXdk\ConversationKeyChangeParams;
use XDevPlatform\ChatXdk\DecryptEventsParams;
use XDevPlatform\ChatXdk\GroupCreateParams;
use XDevPlatform\ChatXdk\GroupMembersChangeParams;
use XDevPlatform\ChatXdk\GroupMembersRemoveParams;

final class PublicKeyTest extends TestCase
{
    public function testAddPublicKeysAndMissingPublicKeysFlow(): void
    {
        $alice = new Party('8001', setIdentity: true);
        $bob = new Party('8002', setIdentity: true, cacheKeys: true);
        try {
            $kc = new KeyChange($alice, [$alice, $bob], '8001:8002');
            $msg = TestHelper::sentMessage($alice, '8001:8002', $kc, 'hello via addPublicKeys', sequenceId: '2100000000000000001');

            $first = $bob->chat->decryptEvents(new DecryptEventsParams(events: [$kc->eventB64, $msg]));
            $missing = $bob->chat->missingPublicKeys($first);
            $this->assertSame(['8001'], $missing);

            $bob->chat->addPublicKeys(['8001' => [$alice->publicKeyRecord()]]);
            $second = $bob->chat->decryptEvents(new DecryptEventsParams(events: [$kc->eventB64, $msg]));
            $this->assertEmpty($second->errors);
            $this->assertSame([], $bob->chat->missingPublicKeys($second));
            $this->assertSame('hello via addPublicKeys', $second->events[1]->event['content']['text']);
        } finally {
            $alice->close();
            $bob->close();
        }
    }

    public function testResolvePublicKeysHookDrivesDecryptAndAllFourPrepareCalls(): void
    {
        $alice = new Party('8011', setIdentity: true);
        $bob = new Party('8012', setIdentity: true);
        $carol = new Party('8013', setIdentity: true);
        try {
            $directory = [
                '8011' => [$alice->publicKeyRecord()],
                '8012' => [$bob->publicKeyRecord()],
                '8013' => [$carol->publicKeyRecord()],
            ];
            $asked = [];
            $resolver = static function (array $userIds) use (&$asked, $directory): array {
                foreach ($userIds as $u) {
                    $asked[] = $u;
                }
                $out = [];
                foreach ($userIds as $u) {
                    if (isset($directory[$u])) {
                        $out[$u] = $directory[$u];
                    }
                }
                return $out;
            };

            $alice->chat->setResolvePublicKeys($resolver);
            $bob->chat->setResolvePublicKeys($resolver);

            // 1. prepareConversationKeyChange without explicit publicKeys
            $kc = $alice->chat->prepareConversationKeyChange(new ConversationKeyChangeParams(
                conversationId: '8011:8012',
            ));
            $this->assertSame('8011:8012', $kc->conversationId);
            $this->assertCount(2, $kc->conversationParticipantKeys);

            // 2. prepareGroupCreate without explicit publicKeys
            $created = $alice->chat->prepareGroupCreate(new GroupCreateParams(
                conversationId: 'g801',
                memberIds: ['8011', '8012'],
                adminIds: ['8011'],
            ));
            $this->assertCount(2, $created->conversationParticipantKeys);

            // 3. prepareGroupMembersChange without explicit publicKeys
            $added = $alice->chat->prepareGroupMembersChange(new GroupMembersChangeParams(
                conversationId: 'g801',
                newMemberIds: ['8013'],
                currentMemberIds: ['8011', '8012'],
                currentAdminIds: ['8011'],
                currentPendingMemberIds: [],
            ));
            $this->assertCount(3, $added->conversationParticipantKeys);

            // 4. prepareGroupMembersRemove without explicit publicKeys
            $removed = $alice->chat->prepareGroupMembersRemove(new GroupMembersRemoveParams(
                conversationId: 'g801',
                userIds: ['8013'],
                remainingMemberIds: ['8011', '8012'],
            ));
            $this->assertCount(2, $removed->conversationParticipantKeys);

            // 5. decryptEvents automatically resolves missing signer key
            $kcEv = TestHelper::deliverAction($kc->actionSignatures[0], '8011', '8011:8012', '2100000000000000000');
            $batch = $bob->chat->decryptEvents(new DecryptEventsParams(events: [$kcEv]));
            $this->assertEmpty($batch->errors);
            $this->assertTrue($batch->events[0]->event['verified']);
        } finally {
            $alice->close();
            $bob->close();
            $carol->close();
        }
    }
}
