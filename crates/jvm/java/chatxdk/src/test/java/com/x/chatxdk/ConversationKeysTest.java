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
                prepared.conversationKeyVersion, conversationId.replace(':', '-'), ev);
    }

    @Test
    void happyPathColdCacheSendAndDecrypt() throws Exception {
        try (TestParty alice = new TestParty("100", "1");
                TestParty bob = new TestParty("200", "1")) {
            bob.chat.setCacheKeys(true);
            ConversationKeyRecord rec = makeKeyRecord(bob, Arrays.asList(alice, bob), "100:200");

            List<String> calls = new ArrayList<>();
            alice.chat.setResolvePublicKeys(ids -> pkMap(bob));
            alice.chat.setResolveConversationKeys((convId, versions) -> {
                calls.add(convId + ":" + versions.size());
                return Collections.singletonList(rec);
            });

            SendPayload sent1 = alice.chat.encryptMessage(
                    new EncryptMessageParams("100:200", "hello from jvm"));
            assertEquals(rec.keyVersion, sent1.conversationKeyVersion);
            assertEquals(Collections.singletonList("100-200:0"), calls);

            SendPayload sent2 = alice.chat.encryptMessage(
                    new EncryptMessageParams("100-200", "cached"));
            assertEquals(rec.keyVersion, sent2.conversationKeyVersion);
            assertEquals(1, calls.size());

            bob.chat.addPublicKeys(pkMap(alice));
            DecryptEventsResult dec = bob.chat.decryptEvents(
                    new DecryptEventsParams(Collections.singletonList(sent1.eventB64)));
            assertTrue(dec.errors.isEmpty());
            assertEquals(1, dec.events.size());
        }
    }

    @Test
    void keyVersionsChunkingAnd200WithErrors() throws Exception {
        try (TestParty alice = new TestParty("100", "1")) {
            List<List<String>> batches = new ArrayList<>();
            alice.chat.setResolveConversationKeys((convId, versions) -> {
                assertEquals("100-200", convId);
                batches.add(new ArrayList<>(versions));
                return Collections.emptyList();
            });

            List<String> versions = new ArrayList<>();
            for (int i = 0; i < 22; i++) {
                versions.add(String.valueOf(1001 + i));
            }
            AddConversationKeysResult res = alice.chat.refreshConversationKeys("100:200", versions);
            assertTrue(res.errors.isEmpty());
            assertNull(res.conversationKeys.latestVersion);
            assertEquals(2, batches.size());
            assertEquals(20, batches.get(0).size());
            assertEquals(2, batches.get(1).size());

            ChatXdkException ex = assertThrows(
                    ChatXdkException.class,
                    () -> alice.chat.refreshConversationKeys("100-200", Collections.singletonList("0")));
            assertEquals(ChatXdkException.Kind.INVALID_INPUT, ex.getKind());

            AddConversationKeysResult empty = alice.chat.addConversationKeysJson(
                    "{\"errors\":[{\"type\":\"https://api.x.com/2/problems/resource-not-found\"}]}");
            assertTrue(empty.errors.isEmpty());
            assertNull(empty.conversationKeys.latestVersion);
        }
    }

    @Test
    void tamperedOrMismatchedEncodedEventRejected() throws Exception {
        try (TestParty alice = new TestParty("100", "1");
                TestParty bob = new TestParty("200", "1")) {
            alice.chat.addPublicKeys(pkMap(bob));
            ConversationKeyRecord rec = makeKeyRecord(bob, Arrays.asList(alice, bob), "100:200");

            byte[] raw = Base64.getDecoder().decode(rec.encodedEvent);
            raw[raw.length - 5] ^= (byte) 0xFF;
            ConversationKeyRecord tampered = new ConversationKeyRecord(
                    rec.keyVersion, rec.conversationId, Base64.getEncoder().encodeToString(raw));
            ConversationKeyRecord wrongVer = new ConversationKeyRecord(
                    "999999", rec.conversationId, rec.encodedEvent);
            ConversationKeyRecord wrongConv = new ConversationKeyRecord(
                    rec.keyVersion, "100-300", rec.encodedEvent);

            AddConversationKeysResult added = alice.chat.addConversationKeys(
                    Arrays.asList(tampered, wrongVer, wrongConv));
            assertEquals(3, added.errors.size());
            assertNull(added.conversationKeys.latestVersion);

            ChatXdkException ex = assertThrows(
                    ChatXdkException.class,
                    () -> alice.chat.encryptMessage(new EncryptMessageParams("100-200", "blocked")));
            assertEquals(ChatXdkException.Kind.INVALID_STATE, ex.getKind());
        }
    }

    @Test
    void recoverSendBothProblemsAndDecryptMissingKeyHook() throws Exception {
        try (TestParty alice = new TestParty("100", "1");
                TestParty bobV1 = new TestParty("200", "1");
                TestParty bobV2 = new TestParty("200", "2")) {
            alice.chat.addPublicKeys(pkMap(bobV1));

            ConversationKeyRecord rec1 =
                    makeKeyRecord(bobV1, Arrays.asList(alice, bobV1), "100:200");
            Thread.sleep(5);
            ConversationKeyRecord rec2 =
                    makeKeyRecord(bobV1, Arrays.asList(alice, bobV1), "100:200");

            alice.chat.addConversationKeys(Collections.singletonList(rec1));
            alice.chat.setResolveConversationKeys(
                    (cid, vers) -> Collections.singletonList(rec2));

            SendRecovery recov1 = alice.chat.recoverSend(new RecoverSendParams(
                    "100-200", "https://api.x.com/2/problems/conversation-key-out-of-date"));
            assertEquals(SendRecoveryAction.REENCRYPT, recov1.action);
            assertEquals(rec2.keyVersion, recov1.conversationKeyVersion);

            SendPayload retried = alice.chat.encryptMessage(
                    new EncryptMessageParams("100-200", "retried"));
            assertEquals(rec2.keyVersion, retried.conversationKeyVersion);

            alice.chat.setResolvePublicKeys(ids -> pkMap(alice, bobV2));
            SendRecovery recov2 = alice.chat.recoverSend(
                    new RecoverSendParams(
                            "100-200", "https://api.x.com/2/problems/recipient-key-changed")
                            .conversationKeyVersion("9000000000002"));
            assertEquals(SendRecoveryAction.ROTATE_KEY, recov2.action);
            assertNotNull(recov2.keyChange);
            assertEquals("9000000000002", recov2.conversationKeyVersion);
            assertEquals(32, recov2.keyChange.conversationKey.length);

            SendPayload after = alice.chat.encryptMessage(
                    new EncryptMessageParams("100-200", "after rotate"));
            assertEquals("9000000000002", after.conversationKeyVersion);

            bobV2.chat.addPublicKeys(pkMap(alice));
            String kcEvent = deliveredAction(
                    recov2.keyChange.actionSignatures.get(0), "100", "100:200", ENFORCED_SEQUENCE);
            bobV2.chat.setResolveConversationKeys((cid, vers) -> {
                if (vers.size() == 1 && "9000000000002".equals(vers.get(0))) {
                    return Collections.singletonList(
                            new ConversationKeyRecord("9000000000002", cid, kcEvent));
                }
                return Collections.emptyList();
            });
            DecryptEventsResult dec = bobV2.chat.decryptEvents(
                    new DecryptEventsParams(Collections.singletonList(after.eventB64)));
            assertTrue(dec.errors.isEmpty());
            assertEquals(1, dec.events.size());
        }
    }
}
