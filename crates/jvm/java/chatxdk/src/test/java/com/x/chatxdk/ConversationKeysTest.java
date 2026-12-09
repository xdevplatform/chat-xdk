package com.x.chatxdk;

import com.x.chatxdk.Types.*;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

class ConversationKeysTest {

    private static final String ENFORCED_SEQUENCE = "2100000000000000000";

    @BeforeAll
    static void keepFeatureFetchesOffline() {
        FeatureServer.keepOffline();
    }

    private static void writeBytes(ByteArrayOutputStream out, byte[] data) {
        out.write(data, 0, data.length);
    }

    private static void writeString(ByteArrayOutputStream out, int id, String value) {
        byte[] data = value.getBytes(StandardCharsets.UTF_8);
        out.write(11);
        out.write(id >> 8);
        out.write(id);
        out.write(data.length >> 24);
        out.write(data.length >> 16);
        out.write(data.length >> 8);
        out.write(data.length);
        writeBytes(out, data);
    }

    private static void writeStruct(ByteArrayOutputStream out, int id, byte[] struct) {
        out.write(12);
        out.write(id >> 8);
        out.write(id);
        writeBytes(out, struct);
    }

    private static String deliveredAction(
            ActionSignature action, String senderId, String conversationId, String sequenceId) {
        MessageEventSignature signed = action.messageEventSignature;
        ByteArrayOutputStream signature = new ByteArrayOutputStream();
        writeString(signature, 1, signed.signature);
        writeString(signature, 2, signed.publicKeyVersion);
        writeString(signature, 3, signed.signatureVersion);
        signature.write(0);
        ByteArrayOutputStream event = new ByteArrayOutputStream();
        writeString(event, 1, sequenceId);
        writeString(event, 2, action.messageId);
        writeString(event, 3, senderId);
        writeString(event, 4, conversationId);
        writeStruct(event, 7, Base64.getDecoder().decode(action.encodedMessageEventDetail));
        writeStruct(event, 9, signature.toByteArray());
        event.write(0);
        return Base64.getEncoder().encodeToString(event.toByteArray());
    }

    private static final class TestParty implements AutoCloseable {
        final Chat chat = new Chat();
        final String userId;
        final String version;
        final PublicKeyRecord record;
        final PublicKeyInput publicKey;

        TestParty(String userId, String version) throws Exception {
            this.userId = userId;
            this.version = version;
            PublicKeyRegistration reg = chat.generateKeypairs().publicKey;
            chat.setIdentity(new SetIdentityParams(userId, version));
            this.record = new PublicKeyRecord(
                    version, reg.publicKey, reg.signingPublicKey, reg.identityPublicKeySignature);
            this.publicKey = new PublicKeyInput(userId, reg.publicKey, version);
        }

        @Override
        public void close() {
            chat.close();
        }
    }

    private static Map<String, List<PublicKeyRecord>> pkMap(TestParty... parties) {
        Map<String, List<PublicKeyRecord>> map = new LinkedHashMap<>();
        for (TestParty p : parties) {
            map.put(p.userId, Collections.singletonList(p.record));
        }
        return map;
    }

    private static ConversationKeyRecord makeKeyRecord(
            TestParty signer, List<TestParty> members, String conversationId) throws Exception {
        List<PublicKeyInput> publicKeys = new ArrayList<>();
        for (TestParty m : members) {
            publicKeys.add(m.publicKey);
        }
        ConversationKeyChangeParams params = new ConversationKeyChangeParams(publicKeys);
        params.senderId = signer.userId;
        params.signingKeyVersion = signer.version;
        params.conversationId = conversationId;
        PreparedConversationChange prepared = signer.chat.prepareConversationKeyChange(params);
        String ev = deliveredAction(
                prepared.actionSignatures.get(0), signer.userId, conversationId, ENFORCED_SEQUENCE);
        return new ConversationKeyRecord(
                prepared.conversationKeyVersion, conversationId, ev);
    }

    @Test
    void coldCacheHookRestIdAndDecryptAutoFetch() throws Exception {
        try (TestParty alice = new TestParty("100", "1");
                TestParty bob = new TestParty("200", "1")) {
            ConversationKeyRecord rec = makeKeyRecord(bob, Arrays.asList(alice, bob), "100:200");

            List<String> aliceCalls = new ArrayList<>();
            alice.chat.setResolvePublicKeys(ids -> pkMap(bob));
            alice.chat.setResolveConversationKeys((convId, versions) -> {
                aliceCalls.add(convId + "|" + String.join(",", versions));
                return Collections.singletonList(rec);
            });

            SendPayload sent1 = alice.chat.encryptMessage(
                    new EncryptMessageParams("100:200", "hello from jvm"));
            assertEquals(rec.keyVersion, sent1.conversationKeyVersion);
            assertEquals(Collections.singletonList("100-200|"), aliceCalls);

            alice.chat.encryptMessage(new EncryptMessageParams("100:200", "second hits cache"));
            assertEquals(1, aliceCalls.size());

            List<String> bobCalls = new ArrayList<>();
            bob.chat.setResolvePublicKeys(ids -> pkMap(alice, bob));
            bob.chat.setResolveConversationKeys((convId, versions) -> {
                bobCalls.add(convId + "|" + String.join(",", versions));
                return Collections.singletonList(rec);
            });
            DecryptEventsResult decrypted = bob.chat.decryptEvents(
                    new DecryptEventsParams(Collections.singletonList(sent1.eventB64)));
            assertEquals(1, decrypted.events.size());
            assertEquals("100:200", decrypted.events.get(0).event.path("conversation_id").asText());
            assertEquals(
                    "hello from jvm",
                    decrypted.events.get(0).event.path("content").path("text").asText());
            assertEquals(Collections.singletonList("100-200|" + rec.keyVersion), bobCalls);
        }
    }

    @Test
    void rejectsTamperedConversationKeyEvent() throws Exception {
        try (TestParty alice = new TestParty("100", "1");
                TestParty bob = new TestParty("200", "1")) {
            bob.chat.setCacheKeys(true);
            bob.chat.addPublicKeys(pkMap(alice));

            ConversationKeyRecord rec = makeKeyRecord(alice, Arrays.asList(alice, bob), "100:200");
            byte[] raw = Base64.getDecoder().decode(rec.encodedEvent);
            raw[raw.length - 1] ^= (byte) 0xff;
            ConversationKeyRecord tampered = new ConversationKeyRecord(
                    rec.keyVersion, "100:200", Base64.getEncoder().encodeToString(raw));

            assertThrows(ChatXdkException.class, () -> bob.chat.addConversationKeys(Collections.singletonList(tampered)));
            assertThrows(ChatXdkException.class, () -> bob.chat.encryptMessage(
                    new EncryptMessageParams("100:200", "must not use tampered key")));
        }
    }

    @Test
    void recoverSendOutOfDateAndDowngradeRejection() throws Exception {
        try (TestParty alice = new TestParty("100", "1");
                TestParty bob = new TestParty("200", "1")) {
            alice.chat.setCacheKeys(true);
            alice.chat.addPublicKeys(pkMap(alice, bob));
            ConversationKeyRecord rec1 = makeKeyRecord(alice, Arrays.asList(alice, bob), "100:200");
            Thread.sleep(5);
            ConversationKeyRecord rec2 = makeKeyRecord(bob, Arrays.asList(alice, bob), "100:200");
            alice.chat.addConversationKeys(Collections.singletonList(rec1));

            AtomicReference<ConversationKeyRecord> latest = new AtomicReference<>(rec1);
            List<String> recoveryCalls = new ArrayList<>();
            alice.chat.setResolveConversationKeys((convId, versions) -> {
                recoveryCalls.add(convId + "|" + String.join(",", versions));
                return Collections.singletonList(latest.get());
            });

            assertThrows(ChatXdkException.class, () -> alice.chat.recoverSend(
                    new RecoverSendParams("100:200", SendProblem.CONVERSATION_KEY_OUT_OF_DATE)));

            recoveryCalls.clear();
            latest.set(rec2);
            SendRecovery recovery = alice.chat.recoverSend(
                    new RecoverSendParams("100:200", SendProblem.CONVERSATION_KEY_OUT_OF_DATE));
            assertEquals(SendRecoveryAction.REENCRYPT, recovery.action);
            assertEquals(rec2.keyVersion, recovery.conversationKeyVersion);
            assertNull(recovery.keyChange);
            assertEquals(Collections.singletonList("100-200|"), recoveryCalls);

            SendPayload resent = alice.chat.encryptMessage(
                    new EncryptMessageParams("100:200", "reencrypted"));
            assertEquals(rec2.keyVersion, resent.conversationKeyVersion);
        }
    }

    @Test
    void recoverSendRecipientKeyChanged() throws Exception {
        try (TestParty alice = new TestParty("100", "1");
                TestParty bobV1 = new TestParty("200", "1");
                TestParty bobV2 = new TestParty("200", "2")) {
            alice.chat.setCacheKeys(true);
            alice.chat.addPublicKeys(pkMap(alice, bobV1));
            ConversationKeyRecord rec1 = makeKeyRecord(alice, Arrays.asList(alice, bobV1), "100:200");
            alice.chat.addConversationKeys(Collections.singletonList(rec1));

            AtomicInteger pkCalls = new AtomicInteger();
            alice.chat.setResolvePublicKeys(ids -> {
                pkCalls.incrementAndGet();
                return pkMap(alice, bobV2);
            });

            SendRecovery recovery = alice.chat.recoverSend(
                    new RecoverSendParams("100:200", SendProblem.RECIPIENT_KEY_CHANGED)
                            .memberIds(Arrays.asList("100", "200")));
            assertEquals(SendRecoveryAction.ROTATE_KEY, recovery.action);
            assertNotNull(recovery.keyChange);
            assertEquals(1, pkCalls.get());

            SendPayload afterRotation = alice.chat.encryptMessage(
                    new EncryptMessageParams("100:200", "after rotation"));
            assertEquals(recovery.conversationKeyVersion, afterRotation.conversationKeyVersion);

            bobV2.chat.setCacheKeys(true);
            bobV2.chat.addPublicKeys(pkMap(alice));
            String changeEv = deliveredAction(
                    recovery.keyChange.actionSignatures.get(0), alice.userId, "100:200", ENFORCED_SEQUENCE);
            DecryptEventsResult dec = bobV2.chat.decryptEvents(
                    new DecryptEventsParams(Arrays.asList(changeEv, afterRotation.eventB64)));
            assertEquals(2, dec.events.size());
            assertEquals(
                    "after rotation",
                    dec.events.get(1).event.path("content").path("text").asText());

            try (TestParty appOwner = new TestParty("9200", "1")) {
                ConnectedApp appEntry = new ConnectedApp();
                appEntry.clientAppId = "app-recover";
                appEntry.ownerId = appOwner.userId;
                appEntry.publicKeyVersion = appOwner.record.publicKeyVersion;
                appEntry.publicKey = appOwner.record.publicKey;
                appEntry.signingPublicKey = appOwner.record.signingPublicKey;
                appEntry.identityPublicKeySignature = appOwner.record.identityPublicKeySignature;

                PublicKeyRecord bobWithApp = new PublicKeyRecord();
                bobWithApp.publicKeyVersion = bobV2.record.publicKeyVersion;
                bobWithApp.publicKey = bobV2.record.publicKey;
                bobWithApp.signingPublicKey = bobV2.record.signingPublicKey;
                bobWithApp.identityPublicKeySignature = bobV2.record.identityPublicKeySignature;
                bobWithApp.connectedApps = Collections.singletonList(appEntry);

                Map<String, List<PublicKeyRecord>> refreshed = new LinkedHashMap<>();
                refreshed.put(alice.userId, Collections.singletonList(alice.record));
                refreshed.put(bobV2.userId, Collections.singletonList(bobWithApp));
                alice.chat.setResolvePublicKeys(ids -> refreshed);

                SendRecovery appRecovery = alice.chat.recoverSend(
                        new RecoverSendParams("100:200", SendProblem.CONNECTED_APP_KEYS_CHANGED));
                assertEquals(SendRecoveryAction.ROTATE_KEY, appRecovery.action);
                assertNotNull(appRecovery.keyChange);
                assertEquals(1, appRecovery.keyChange.connectedAppConversationKeys.size());
                assertEquals(appOwner.userId, appRecovery.keyChange.connectedAppConversationKeys.get(0).userId);
                byte[] unwrapped = appOwner.chat.decryptConversationKey(
                        appRecovery.keyChange.connectedAppConversationKeys.get(0).encryptedConversationKey);
                assertArrayEquals(appRecovery.keyChange.conversationKey, unwrapped);
            }
        }
    }

    @Test
    void groupConversationIdUnchangedInHook() throws Exception {
        try (TestParty alice = new TestParty("100", "1");
                TestParty bob = new TestParty("200", "1")) {
            ConversationKeyRecord groupRec = makeKeyRecord(bob, Arrays.asList(alice, bob), "g900");
            alice.chat.addPublicKeys(pkMap(bob));

            List<String> calls = new ArrayList<>();
            alice.chat.setResolveConversationKeys((convId, versions) -> {
                calls.add(convId + "|" + String.join(",", versions));
                return Collections.singletonList(groupRec);
            });

            EncryptReplyParams replyParams = new EncryptReplyParams("g900", "group reply", null);
            replyParams.replyToSequenceId = "seq-1";
            SendPayload reply = alice.chat.encryptReply(replyParams);
            assertEquals(groupRec.keyVersion, reply.conversationKeyVersion);
            assertEquals(Collections.singletonList("g900|"), calls);

            calls.clear();
            alice.chat.setCacheKeys(false);
            alice.chat.setCacheKeys(true);
            PreparedGroupMetadataChange title = alice.chat.prepareGroupTitleChange(
                    new GroupTitleChangeParams("g900", "New Group Title"));
            assertFalse(title.encryptedValue.isEmpty());
            assertEquals(Collections.singletonList("g900|"), calls);

            List<String> bobCalls = new ArrayList<>();
            bob.chat.addPublicKeys(pkMap(alice, bob));
            bob.chat.setResolveConversationKeys((convId, versions) -> {
                bobCalls.add(convId + "|" + String.join(",", versions));
                return Collections.singletonList(groupRec);
            });
            DecryptEventsResult dec = bob.chat.decryptEvents(
                    new DecryptEventsParams(Collections.singletonList(reply.eventB64)));
            assertEquals(1, dec.events.size());
            assertEquals("g900", dec.events.get(0).event.path("conversation_id").asText());
            assertEquals(Collections.singletonList("g900|" + groupRec.keyVersion), bobCalls);
        }
    }

    @Test
    void senderOverrideTargetEventAndMultiConversationIsolation() throws Exception {
        try (TestParty alice = new TestParty("100", "1");
                TestParty bob = new TestParty("200", "1");
                Chat anon = new Chat()) {
            ConversationKeyRecord dmRec = makeKeyRecord(bob, Arrays.asList(alice, bob), "100:200");
            ConversationKeyRecord grpRec = makeKeyRecord(bob, Arrays.asList(alice, bob), "g900");

            // Bare recipient id + explicit senderId override (without setIdentity) passes "100-200".
            ImportKeysParams importParams = new ImportKeysParams(alice.chat.exportKeys());
            importParams.signingKeyVersion = "1";
            anon.importKeys(importParams);
            anon.addPublicKeys(pkMap(alice, bob));
            List<String> anonCalls = new ArrayList<>();
            anon.setResolveConversationKeys((convId, versions) -> {
                anonCalls.add(convId);
                return "100-200".equals(convId) ? Collections.singletonList(dmRec) : Collections.emptyList();
            });
            EncryptMessageParams overrideParams = new EncryptMessageParams("200", "override");
            overrideParams.senderId = "100";
            SendPayload sentOverride = anon.encryptMessage(overrideParams);
            assertEquals(dmRec.keyVersion, sentOverride.conversationKeyVersion);
            assertEquals(Collections.singletonList("100-200"), anonCalls);

            // Cold-cache reaction and edit targeting targetEvent without conversationId.
            alice.chat.addPublicKeys(pkMap(alice, bob));
            List<String> aliceCalls = new ArrayList<>();
            alice.chat.setResolveConversationKeys((convId, versions) -> {
                aliceCalls.add(convId);
                if ("100-200".equals(convId)) return Collections.singletonList(dmRec);
                if ("g900".equals(convId)) return Collections.singletonList(grpRec);
                return Collections.emptyList();
            });
            SendPayload grpMsg = alice.chat.encryptMessage(new EncryptMessageParams("g900", "group"));

            ByteArrayOutputStream deliveredBuf = new ByteArrayOutputStream();
            writeString(deliveredBuf, 1, "2100000000000000001");
            writeBytes(deliveredBuf, Base64.getDecoder().decode(sentOverride.eventB64));
            String deliveredTarget = Base64.getEncoder().encodeToString(deliveredBuf.toByteArray());

            aliceCalls.clear();
            alice.chat.setCacheKeys(false);
            alice.chat.setCacheKeys(true);
            SendPayload react = alice.chat.encryptAddReaction(
                    new EncryptReactionParams(deliveredTarget, "👍"));
            assertEquals(dmRec.keyVersion, react.conversationKeyVersion);
            assertEquals(Collections.singletonList("100-200"), aliceCalls);

            aliceCalls.clear();
            alice.chat.setCacheKeys(false);
            alice.chat.setCacheKeys(true);
            SendPayload edit = alice.chat.encryptEdit(
                    new EncryptEditParams(deliveredTarget, "edited"));
            assertEquals(dmRec.keyVersion, edit.conversationKeyVersion);
            assertEquals(Collections.singletonList("100-200"), aliceCalls);

            // Multi-conversation batch: tampered g900 record must not poison 100-200.
            ConversationKeyRecord badGrp = new ConversationKeyRecord(
                    grpRec.keyVersion, grpRec.conversationId, "AAAA");
            bob.chat.addPublicKeys(pkMap(alice, bob));
            bob.chat.setResolveConversationKeys((convId, versions) -> {
                if ("100-200".equals(convId)) return Collections.singletonList(dmRec);
                if ("g900".equals(convId)) return Collections.singletonList(badGrp);
                return Collections.emptyList();
            });
            DecryptEventsResult isolated = bob.chat.decryptEvents(
                    new DecryptEventsParams(Arrays.asList(sentOverride.eventB64, grpMsg.eventB64)));
            assertEquals(1, isolated.events.size());
            assertEquals("100:200", isolated.events.get(0).event.path("conversation_id").asText());
            assertTrue(isolated.errors.containsKey("1"));
        }
    }
}
