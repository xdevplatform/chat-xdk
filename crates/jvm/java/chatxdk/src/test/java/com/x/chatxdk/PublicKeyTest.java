package com.x.chatxdk;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.x.chatxdk.KeyChangeSignerTest.KeyChange;
import com.x.chatxdk.KeyChangeSignerTest.Party;
import com.x.chatxdk.Types.*;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static com.x.chatxdk.KeyChangeSignerTest.GROUP;
import static com.x.chatxdk.KeyChangeSignerTest.KEY_VERSION;
import static com.x.chatxdk.KeyChangeSignerTest.sentMessage;
import static com.x.chatxdk.TestCompat.*;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Other users' public keys: the signing keys a batch reports missing, the records
 * {@link Chat#addPublicKeys} stores, the lookups that are not repeated at once, the keys the
 * prepare calls read from the store, and the resolver that fetches what is missing.
 */
class PublicKeyTest {

    @BeforeAll
    static void keepFeatureFetchesOffline() {
        FeatureServer.keepOffline();
    }

    /** A party whose chat has its user as session identity. */
    private static Party session(String userId) throws Exception {
        Party party = new Party(userId);
        party.chat.setIdentity(new SetIdentityParams(userId, KEY_VERSION));
        return party;
    }

    /** The record the X API returns for {@code party}'s keys. */
    private static PublicKeyRecord recordOf(Party party) {
        SigningKeyEntry key = party.signingKey;
        return new PublicKeyRecord(
                key.publicKeyVersion, key.identityPublicKey, key.publicKey, key.identityPublicKeySignature);
    }

    /** The records of {@code parties}, by user id. */
    private static Map<String, List<PublicKeyRecord>> recordsOf(Party... parties) {
        Map<String, List<PublicKeyRecord>> records = new LinkedHashMap<>();
        for (Party party : parties) {
            records.put(party.userId, listOf(recordOf(party)));
        }
        return records;
    }

    /**
     * The record of {@code party}'s keys as the X API's JSON: the key version written as
     * {@code version}, and fields the SDK does not read.
     */
    private static String apiRecord(Party party, String version) {
        SigningKeyEntry key = party.signingKey;
        return String.format(
                "{\n"
                        + "  \"public_key_version\": %s,\n"
                        + "  \"public_key\": \"%s\",\n"
                        + "  \"signing_public_key\": \"%s\",\n"
                        + "  \"identity_public_key_signature\": \"%s\",\n"
                        + "  \"juicebox_config\": {\"max_guess_count\": 20, \"token_map\": []},\n"
                        + "  \"public_key_fingerprint\": null\n"
                        + "}\n",
                version, key.identityPublicKey, key.publicKey, key.identityPublicKeySignature);
    }

    /** A resolver that answers from the records of the parties it knows, and the user ids of each call it gets. */
    private static final class Directory implements PublicKeyResolver {
        final List<List<String>> calls = new ArrayList<>();
        private final Map<String, List<PublicKeyRecord>> known;

        Directory(Party... parties) {
            known = recordsOf(parties);
        }

        @Override
        public Map<String, List<PublicKeyRecord>> resolve(List<String> userIds) {
            calls.add(Collections.unmodifiableList(new ArrayList<>(userIds)));
            Map<String, List<PublicKeyRecord>> found = new LinkedHashMap<>();
            for (String userId : userIds) {
                if (known.containsKey(userId)) {
                    found.put(userId, known.get(userId));
                }
            }
            return found;
        }
    }

    /**
     * An admin who rotates a group's key and sends no message, a member who sends a message under
     * that key, and the bot that receives both events.
     */
    private static final class Page implements AutoCloseable {
        final Party admin = new Party("5001");
        final Party member = new Party("5002");
        final Party bot = session("5003");
        final KeyChange change;
        final List<String> events;

        Page() throws Exception {
            change = new KeyChange(admin, listOf(admin, member, bot), GROUP);
            events = listOf(change.eventB64, sentMessage(member, GROUP, change, "hello group"));
        }

        /** The bot's decryptEvents of the page with no signing keys passed. */
        DecryptEventsResult decrypt() throws Exception {
            return bot.chat.decryptEvents(new DecryptEventsParams(events));
        }

        /** The key version the bot encrypts under in the group when the call passes no key. */
        String sendVersion() throws Exception {
            return bot.chat.encryptMessage(new EncryptMessageParams(GROUP, "hi")).conversationKeyVersion;
        }

        @Override
        public void close() {
            admin.close();
            member.close();
            bot.close();
        }
    }

    /** The text of each message among a result's events. */
    private static List<String> texts(DecryptEventsResult result) {
        List<String> texts = new ArrayList<>();
        for (DecryptedEvent decrypted : result.events) {
            if ("Message".equals(decrypted.event.path("type").asText())) {
                texts.add(decrypted.event.path("content").path("text").asText());
            }
        }
        return texts;
    }

    /** Asserts that {@code missing} names the signing key {@code userId} signs with. */
    private static void assertMissing(MissingSigningKey missing, String userId) {
        assertEquals(userId, missing.userId);
        assertEquals(KEY_VERSION, missing.publicKeyVersion);
    }

    /** Asserts that the page decrypted: no error, no missing key, and the member's message. */
    private static void assertDecrypted(DecryptEventsResult result) {
        assertTrue(result.errors.isEmpty(), result.errors.toString());
        assertTrue(result.missingSigningKeys.isEmpty());
        assertEquals(listOf("hello group"), texts(result));
    }

    /** The users a prepared change encrypted its key to, sorted. */
    private static List<String> recipients(PreparedConversationChange prepared) {
        List<String> userIds = new ArrayList<>();
        for (ConversationParticipantKey key : prepared.conversationParticipantKeys) {
            userIds.add(key.userId);
        }
        Collections.sort(userIds);
        return userIds;
    }

    /** A prepare call made on a chat. */
    @FunctionalInterface
    private interface Prepare {
        PreparedConversationChange on(Chat chat) throws Exception;
    }

    /**
     * A prepare call of user 5001 that passes no public keys: the conversation id its result
     * carries, and the users it encrypts its key to, in the order the call names them.
     */
    private static final class Keyless {
        private final String name;
        private final String conversationId;
        private final List<String> members;
        private final Prepare prepare;

        Keyless(String name, String conversationId, List<String> members, Prepare prepare) {
            this.name = name;
            this.conversationId = conversationId;
            this.members = members;
            this.prepare = prepare;
        }

        String name() {
            return name;
        }

        String conversationId() {
            return conversationId;
        }

        List<String> members() {
            return members;
        }

        Prepare prepare() {
            return prepare;
        }
    }

    /**
     * The four calls that make a conversation key, as user 5001 makes them with no public keys
     * in the group it shares with 5002: the create, adding 5004, removing 5004, and a key
     * rotation; then a key change in the one-to-one with 5002.
     */
    private static List<Keyless> keylessPrepares() {
        List<String> both = listOf("5001", "5002");
        GroupMembersRemoveParams removal = new GroupMembersRemoveParams(GROUP, listOf("5004"));
        removal.remainingMemberIds = both;
        ConversationKeyChangeParams rotation = new ConversationKeyChangeParams();
        rotation.conversationId = GROUP;
        rotation.memberIds = both;
        // A one-to-one names its two users by its id: here the other user's id alone.
        ConversationKeyChangeParams direct = new ConversationKeyChangeParams();
        direct.conversationId = "5002";
        return listOf(
                new Keyless(
                        "group create",
                        GROUP,
                        both,
                        chat -> chat.prepareGroupCreate(new GroupCreateParams(GROUP, both, listOf("5001")))),
                new Keyless(
                        "group members change",
                        GROUP,
                        listOf("5001", "5002", "5004"),
                        chat -> chat.prepareGroupMembersChange(new GroupMembersChangeParams(
                                GROUP, listOf("5004"), both, listOf("5001"), listOf()))),
                new Keyless("group members remove", GROUP, both, chat -> chat.prepareGroupMembersRemove(removal)),
                new Keyless("key change", GROUP, both, chat -> chat.prepareConversationKeyChange(rotation)),
                new Keyless(
                        "one-to-one key change",
                        "5001:5002",
                        both,
                        chat -> chat.prepareConversationKeyChange(direct)));
    }

    @Test
    void decryptEventsReportsTheSigningKeysItWasMissing() throws Exception {
        try (Page page = new Page()) {
            DecryptEventsResult result = page.decrypt();

            assertTrue(result.events.isEmpty());
            assertEquals(setOf("0", "1"), result.missingSigningKeys.keySet());
            assertMissing(result.missingSigningKeys.get("0"), "5001");
            assertMissing(result.missingSigningKeys.get("1"), "5002");
            assertEquals(listOf("5001", "5002"), page.bot.chat.missingPublicKeys(result));

            // Nothing was added: neither key is asked for again at once.
            assertTrue(page.bot.chat.missingPublicKeys(result).isEmpty());

            // With the member's keys given, only the admin's is missing.
            DecryptEventsParams params = new DecryptEventsParams(page.events);
            params.signingKeys = listOf(page.member.signingKey);
            result = page.bot.chat.decryptEvents(params);
            assertEquals(setOf("0"), result.missingSigningKeys.keySet());
            assertMissing(result.missingSigningKeys.get("0"), "5001");
        }
    }

    @Test
    void addPublicKeysStoresTheRecordsTheApiReturns() throws Exception {
        try (Page page = new Page()) {
            // The admin's key version is written as a string and the member's as a number.
            ObjectMapper mapper = new ObjectMapper();
            PublicKeyRecord admin =
                    mapper.readValue(apiRecord(page.admin, "\"" + KEY_VERSION + "\""), PublicKeyRecord.class);
            PublicKeyRecord member = mapper.readValue(apiRecord(page.member, KEY_VERSION), PublicKeyRecord.class);
            assertEquals(KEY_VERSION, admin.publicKeyVersion);
            assertEquals(KEY_VERSION, member.publicKeyVersion);
            assertEquals(page.member.signingKey.identityPublicKey, member.publicKey);
            assertEquals(page.member.signingKey.publicKey, member.signingPublicKey);
            assertEquals(page.member.signingKey.identityPublicKeySignature, member.identityPublicKeySignature);

            // No records add nothing.
            page.bot.chat.addPublicKeys(null);
            page.bot.chat.addPublicKeys(mapOf());
            assertTrue(page.decrypt().events.isEmpty());

            // A record without its signing key is left out.
            PublicKeyRecord partial = recordOf(page.admin);
            partial.signingPublicKey = "";
            page.bot.chat.addPublicKeys(mapOf("5001", listOf(partial)));
            assertTrue(page.decrypt().events.isEmpty());

            page.bot.chat.addPublicKeys(mapOf("5001", listOf(admin), "5002", listOf(member)));
            assertDecrypted(page.decrypt());
        }
    }

    @Test
    void decryptEventsFetchesMissingKeysThroughTheResolverAndDecryptsOnceMore() throws Exception {
        try (Page page = new Page()) {
            Directory directory = new Directory(page.admin, page.member);
            page.bot.chat.setResolvePublicKeys(directory);

            // Signing keys that are passed are what the call verifies with.
            DecryptEventsParams passed = new DecryptEventsParams(page.events);
            passed.signingKeys = listOf(page.member.signingKey);
            DecryptEventsResult result = page.bot.chat.decryptEvents(passed);
            assertEquals(setOf("0"), result.missingSigningKeys.keySet());
            assertTrue(directory.calls.isEmpty());

            assertDecrypted(page.decrypt());
            assertEquals(listOf(listOf("5001", "5002")), directory.calls);

            // Setting a resolver turned the key cache on: a send that passes no key finds the
            // verified key.
            assertEquals(page.change.version, page.sendVersion());

            // The keys are stored: the next page needs no lookup.
            assertDecrypted(page.decrypt());
            assertEquals(1, directory.calls.size());

            // Removing the resolver leaves the key cache on.
            page.bot.chat.setResolvePublicKeys(null);
            assertEquals(page.change.version, page.sendVersion());
        }
    }

    @Test
    void theResolverIsNotCalledAgainForAKeyItCouldNotFind() throws Exception {
        try (Page page = new Page()) {
            // The resolver knows the admin alone.
            Directory directory = new Directory(page.admin);
            page.bot.chat.setResolvePublicKeys(directory);

            // The member's keys are not found, and the result says so.
            DecryptEventsResult result = page.decrypt();
            assertEquals(setOf("1"), result.missingSigningKeys.keySet());
            assertMissing(result.missingSigningKeys.get("1"), "5002");
            assertEquals(listOf(listOf("5001", "5002")), directory.calls);

            // The next call does not ask again.
            result = page.decrypt();
            assertEquals(setOf("1"), result.missingSigningKeys.keySet());
            assertEquals(1, directory.calls.size());
        }
    }

    @Test
    void aResolverThatReturnsNoRecordsLeavesTheKeysMissing() throws Exception {
        try (Page page = new Page()) {
            page.bot.chat.setResolvePublicKeys(userIds -> null);

            DecryptEventsResult result = page.decrypt();
            assertTrue(result.events.isEmpty());
            assertEquals(setOf("0", "1"), result.missingSigningKeys.keySet());
        }
    }

    @Test
    void anExceptionTheResolverThrowsReachesTheCaller() throws Exception {
        IOException failure = new IOException("the directory is down");
        PublicKeyResolver failing = userIds -> {
            throw failure;
        };
        try (Page page = new Page()) {
            page.bot.chat.setResolvePublicKeys(failing);
            assertSame(failure, assertThrows(IOException.class, page::decrypt));
        }
        for (Keyless call : keylessPrepares()) {
            try (Party admin = session("5001")) {
                admin.chat.setResolvePublicKeys(failing);
                assertSame(
                        failure,
                        assertThrows(IOException.class, () -> call.prepare().on(admin.chat), call.name()),
                        call.name());
            }
        }
    }

    @Test
    void prepareCallsTakePublicKeysFromTheStoreWhenNoneArePassed() throws Exception {
        try (Party admin = session("5001");
                Party member = new Party("5002");
                Party joiner = new Party("5004")) {
            admin.chat.addPublicKeys(recordsOf(admin, member, joiner));

            for (Keyless call : keylessPrepares()) {
                PreparedConversationChange prepared = call.prepare().on(admin.chat);
                assertEquals(call.conversationId(), prepared.conversationId, call.name());
                assertEquals(call.members(), recipients(prepared), call.name());
            }

            // Public keys passed as null or as an empty list are read from the store too.
            List<String> both = listOf("5001", "5002");
            assertEquals(
                    both,
                    recipients(admin.chat.prepareGroupCreate(
                            new GroupCreateParams(null, GROUP, both, listOf("5001")))));
            assertEquals(
                    both,
                    recipients(admin.chat.prepareGroupCreate(
                            new GroupCreateParams(listOf(), GROUP, both, listOf("5001")))));
        }
    }

    @Test
    void prepareCallsSayWhosePublicKeysTheStoreLacks() throws Exception {
        try (Party admin = session("5001")) {
            admin.chat.addPublicKeys(recordsOf(admin));

            for (Keyless call : keylessPrepares()) {
                ChatXdkException e =
                        assertThrows(ChatXdkException.class, () -> call.prepare().on(admin.chat), call.name());
                assertEquals(ChatXdkException.Kind.INVALID_INPUT, e.getKind(), call.name());
                assertTrue(
                        e.getMessage().contains("no public keys are stored for user(s) 5002"),
                        call.name() + ": " + e.getMessage());
            }
        }
    }

    @Test
    void theResolverSuppliesThePublicKeysOfPrepareCallsThatPassNone() throws Exception {
        try (Party member = new Party("5002");
                Party joiner = new Party("5004")) {
            for (Keyless call : keylessPrepares()) {
                try (Party admin = session("5001")) {
                    Directory directory = new Directory(admin, member, joiner);
                    admin.chat.setResolvePublicKeys(directory);

                    PreparedConversationChange prepared = call.prepare().on(admin.chat);
                    assertEquals(call.members(), recipients(prepared), call.name());
                    assertEquals(listOf(call.members()), directory.calls, call.name());

                    // The keys are stored: the next call needs no lookup.
                    call.prepare().on(admin.chat);
                    assertEquals(1, directory.calls.size(), call.name());
                }
            }
        }
    }

    @Test
    void theResolverIsNotCalledForPrepareCallsThatPassTheirPublicKeys() throws Exception {
        try (Party admin = session("5001");
                Party member = new Party("5002");
                Party joiner = new Party("5004")) {
            Directory directory = new Directory(admin, member, joiner);
            admin.chat.setResolvePublicKeys(directory);
            List<PublicKeyInput> both = listOf(admin.publicKey, member.publicKey);
            ConversationKeyChangeParams rotation = new ConversationKeyChangeParams(both);
            rotation.conversationId = GROUP;

            // Public keys that are passed are used as they are.
            PreparedConversationChange created = admin.chat.prepareGroupCreate(
                    new GroupCreateParams(both, GROUP, listOf("5001", "5002"), listOf("5001")));
            assertEquals(listOf("5001", "5002"), recipients(created));
            admin.chat.prepareGroupMembersChange(new GroupMembersChangeParams(
                    listOf(admin.publicKey, member.publicKey, joiner.publicKey),
                    GROUP,
                    listOf("5004"),
                    listOf("5001", "5002"),
                    listOf("5001"),
                    listOf()));
            admin.chat.prepareGroupMembersRemove(new GroupMembersRemoveParams(both, GROUP, listOf("5004")));
            admin.chat.prepareConversationKeyChange(rotation);

            assertTrue(directory.calls.isEmpty());
        }
    }

    @Test
    void connectedAppsAreKeptAndEncryptedOnConversationKeyChange() throws Exception {
        try (Party admin = session("5001");
                Party member = new Party("5002");
                Party appOwner = new Party("9001");
                Party fresh = session("5001")) {
            ObjectMapper mapper = new ObjectMapper();
            SigningKeyEntry m = member.signingKey;
            SigningKeyEntry a = appOwner.signingKey;
            String json = String.format(
                    "{\n"
                            + "  \"public_key_version\": \"%s\",\n"
                            + "  \"public_key\": \"%s\",\n"
                            + "  \"signing_public_key\": \"%s\",\n"
                            + "  \"identity_public_key_signature\": \"%s\",\n"
                            + "  \"connected_apps\": [{\n"
                            + "    \"client_app_id\": \"app-1\",\n"
                            + "    \"owner_id\": \"%s\",\n"
                            + "    \"public_key\": \"%s\",\n"
                            + "    \"public_key_version\": \"%s\",\n"
                            + "    \"signing_public_key\": \"%s\",\n"
                            + "    \"identity_public_key_signature\": \"%s\"\n"
                            + "  }],\n"
                            + "  \"connected_apps_version\": \"3\",\n"
                            + "  \"connected_apps_binding_signature\": \"apps-sig\"\n"
                            + "}",
                    m.publicKeyVersion,
                    m.identityPublicKey,
                    m.publicKey,
                    m.identityPublicKeySignature,
                    appOwner.userId,
                    a.identityPublicKey,
                    a.publicKeyVersion,
                    a.publicKey,
                    a.identityPublicKeySignature);
            PublicKeyRecord memberRecord = mapper.readValue(json, PublicKeyRecord.class);
            assertNotNull(memberRecord.connectedApps);
            assertEquals(1, memberRecord.connectedApps.size());

            Map<String, List<PublicKeyRecord>> records = new LinkedHashMap<>();
            records.put(admin.userId, listOf(recordOf(admin)));
            records.put(member.userId, listOf(memberRecord));
            admin.chat.addPublicKeys(records);

            // Group create omits connectedAppConversationKeys (1:1 only).
            PreparedConversationChange created = admin.chat.prepareGroupCreate(
                    new GroupCreateParams(listOf(), GROUP, listOf("5001", "5002"), listOf("5001")));
            assertTrue(created.connectedAppConversationKeys == null
                    || created.connectedAppConversationKeys.isEmpty());

            // Slim PublicKeyInput in a 1:1 enriches from stored connected apps.
            PreparedConversationChange rotated = admin.chat.prepareConversationKeyChange(
                    new ConversationKeyChangeParams(listOf(admin.publicKey, member.publicKey)));
            assertNotNull(rotated.connectedAppConversationKeys);
            assertEquals(1, rotated.connectedAppConversationKeys.size());
            assertEquals(appOwner.userId, rotated.connectedAppConversationKeys.get(0).userId);
            byte[] ckey = appOwner.chat.decryptConversationKey(
                    rotated.connectedAppConversationKeys.get(0).encryptedConversationKey);
            assertArrayEquals(rotated.conversationKey, ckey);

            // Explicit empty connectedApps overrides stored connected apps.
            PublicKeyInput memberOptedOut = new PublicKeyInput(
                    member.publicKey.userId, member.publicKey.identityPublicKey, member.publicKey.publicKeyVersion)
                    .withConnectedApps(Collections.emptyList());
            PreparedConversationChange optedOut = admin.chat.prepareConversationKeyChange(
                    new ConversationKeyChangeParams(listOf(admin.publicKey, memberOptedOut)));
            assertTrue(optedOut.connectedAppConversationKeys == null
                    || optedOut.connectedAppConversationKeys.isEmpty());

            // Explicit PublicKeyInput with connectedApps works without a store.
            PublicKeyInput memberWithApps = new PublicKeyInput(
                    member.publicKey.userId, member.publicKey.identityPublicKey, member.publicKey.publicKeyVersion)
                    .withConnectedApps(memberRecord.connectedApps);
            PreparedConversationChange direct = fresh.chat.prepareConversationKeyChange(
                    new ConversationKeyChangeParams(listOf(admin.publicKey, memberWithApps)));
            assertNotNull(direct.connectedAppConversationKeys);
            assertEquals(1, direct.connectedAppConversationKeys.size());
            assertEquals(appOwner.userId, direct.connectedAppConversationKeys.get(0).userId);

            assertEquals("5001-5002", rotated.restConversationId);
            assertNotNull(rotated.requestBody);
            assertNull(rotated.requestBody.get("conversation_key"));
            assertEquals("9001", rotated.requestBody.get("connected_app_conversation_keys").get(0).get("user_id").asText());

            // Broken connected-app entry is skipped and reported in skippedConnectedApps.
            ConnectedApp badApp = new ConnectedApp(
                    "app-1",
                    appOwner.userId,
                    a.identityPublicKey,
                    a.publicKeyVersion,
                    a.publicKey,
                    "AAAA");
            PublicKeyInput memberWithBadApp = new PublicKeyInput(
                    member.publicKey.userId, member.publicKey.identityPublicKey, member.publicKey.publicKeyVersion)
                    .withConnectedApps(listOf(badApp));
            PreparedConversationChange skipped = fresh.chat.prepareConversationKeyChange(
                    new ConversationKeyChangeParams(listOf(admin.publicKey, memberWithBadApp)));
            assertTrue(skipped.connectedAppConversationKeys == null || skipped.connectedAppConversationKeys.isEmpty());
            assertEquals(1, skipped.skippedConnectedApps.size());
            assertEquals("app-1", skipped.skippedConnectedApps.get(0).clientAppId);
            assertFalse(skipped.skippedConnectedApps.get(0).reason.isEmpty());

            // Connected-app mode via setIdentity(withClientAppId): missing keys errors, resolver loads them.
            appOwner.chat.setIdentity(
                    new SetIdentityParams(appOwner.userId, KEY_VERSION).withClientAppId("app-1"));
            EncryptMessageParams missingParams =
                    new EncryptMessageParams(rotated.conversationId, "missing keys");
            missingParams.conversationKey = ckey;
            missingParams.conversationKeyVersion = rotated.conversationKeyVersion;
            assertEquals(
                    ChatXdkException.Kind.INVALID_INPUT,
                    assertThrows(ChatXdkException.class, () -> appOwner.chat.encryptMessage(missingParams)).getKind());

            appOwner.chat.setResolvePublicKeys(ids -> {
                Map<String, List<PublicKeyRecord>> out = new LinkedHashMap<>();
                for (String id : ids) {
                    if (records.containsKey(id)) {
                        out.put(id, records.get(id));
                    }
                }
                return out;
            });
            EncryptMessageParams msgParams =
                    new EncryptMessageParams(rotated.conversationId, "hello from connected app");
            msgParams.conversationKey = ckey;
            msgParams.conversationKeyVersion = rotated.conversationKeyVersion;
            SendPayload sent = appOwner.chat.encryptMessage(msgParams);
            assertEquals("5001-5002", sent.restConversationId);
            assertEquals(sent.messageId, sent.requestBody.get("message_id").asText());

            DecryptEventParams decParams = new DecryptEventParams(
                    sent.eventB64, Collections.singletonMap(rotated.conversationKeyVersion, ckey));
            JsonNode decrypted = admin.chat.decryptEvent(decParams);
            assertTrue(decrypted.get("verified").asBoolean());
            assertEquals(member.userId, decrypted.get("sender_id").asText());
            assertEquals("hello from connected app", decrypted.get("content").get("text").asText());

            MarkConversationReadParams readParams =
                    new MarkConversationReadParams(rotated.conversationId, "2011626338877079553");
            PreparedAction readAction = appOwner.chat.prepareMarkConversationRead(readParams);
            assertEquals("5001-5002", readAction.restConversationId);
            assertEquals(1, readAction.requestBody.get("action_signatures").size());
            MessageEventSignature sig = readAction.actionSignatures.get(0).messageEventSignature;
            assertNotNull(sig.thirdPartyAppSignature);
            assertEquals("app-1", sig.thirdPartyAppSignature.clientApplicationId);
            assertEquals(appOwner.userId, sig.thirdPartyAppSignature.ownerUserId);
            assertFalse(sig.thirdPartyAppSignature.signature.isEmpty());
            assertFalse(sig.thirdPartyAppSignature.publicKeyVersion.isEmpty());
            assertFalse(sig.thirdPartyAppSignature.signatureVersion.isEmpty());
            assertTrue(sig.signature.isEmpty());
            assertTrue(sig.signatureVersion.isEmpty());
            assertTrue(sig.publicKeyVersion.isEmpty());
            assertTrue(sig.signingPublicKey.isEmpty());
            JsonNode bodySig = readAction.requestBody.get("action_signatures").get(0).get("message_event_signature");
            assertEquals(1, bodySig.size());
            assertTrue(bodySig.has("third_party_app_signature"));
            assertFalse(bodySig.get("third_party_app_signature").has("signing_public_key"));

            // Misuse cases: participant who doesn't list app, group, unsupported prepare actions,
            // wrong sender on business path.
            EncryptMessageParams unauthSender = new EncryptMessageParams(rotated.conversationId, "bad");
            unauthSender.senderId = admin.userId;
            unauthSender.conversationKey = ckey;
            unauthSender.conversationKeyVersion = rotated.conversationKeyVersion;
            assertEquals(
                    ChatXdkException.Kind.INVALID_INPUT,
                    assertThrows(ChatXdkException.class, () -> appOwner.chat.encryptMessage(unauthSender)).getKind());

            EncryptMessageParams groupParams = new EncryptMessageParams(GROUP, "bad");
            groupParams.conversationKey = ckey;
            groupParams.conversationKeyVersion = rotated.conversationKeyVersion;
            assertEquals(
                    ChatXdkException.Kind.INVALID_INPUT,
                    assertThrows(ChatXdkException.class, () -> appOwner.chat.encryptMessage(groupParams)).getKind());

            PreparedConversationChange appKc = appOwner.chat.prepareConversationKeyChange(
                    new ConversationKeyChangeParams(listOf(admin.publicKey, member.publicKey)));
            assertEquals("5001:5002", appKc.conversationId);
            assertNotNull(appKc.actionSignatures.get(0).messageEventSignature.thirdPartyAppSignature);

            for (PreparedAction action : listOf(
                    appOwner.chat.prepareMessageDelete(
                            new MessageDeleteParams(rotated.conversationId, listOf("10"), true)),
                    appOwner.chat.prepareMessageTtlChange(
                            new MessageTtlChangeParams(rotated.conversationId, 86_400_000L)),
                    appOwner.chat.prepareMessageTtlRemove(
                            new MessageTtlRemoveParams(rotated.conversationId)),
                    appOwner.chat.prepareConversationMute(
                            new ConversationMuteParams(rotated.conversationId, true)),
                    appOwner.chat.prepareScreenCapture(
                            new ScreenCaptureParams(rotated.conversationId, ScreenCaptureChange.BlockingEnabled)),
                    appOwner.chat.prepareConversationArchive(
                            new ConversationArchiveParams(rotated.conversationId, true)),
                    appOwner.chat.prepareConversationDelete(
                            new ConversationDeleteParams(rotated.conversationId)))) {
                assertEquals("5001-5002", action.restConversationId);
                assertNotNull(action.actionSignatures.get(0).messageEventSignature.thirdPartyAppSignature);
            }
            PreparedAction directConvDel = admin.chat.prepareConversationDelete(
                    new ConversationDeleteParams(rotated.conversationId));
            assertEquals("5001-5002", directConvDel.restConversationId);
            assertNull(directConvDel.actionSignatures.get(0).messageEventSignature.thirdPartyAppSignature);

            ConversationKeyChangeParams groupKc = new ConversationKeyChangeParams(
                    listOf(admin.publicKey, member.publicKey));
            groupKc.conversationId = GROUP;
            PreparedConversationChange groupKcResult = appOwner.chat.prepareConversationKeyChange(groupKc);
            assertEquals(GROUP, groupKcResult.conversationId);
            assertTrue(groupKcResult.connectedAppConversationKeys == null || groupKcResult.connectedAppConversationKeys.isEmpty());
            assertNotNull(groupKcResult.actionSignatures.get(0).messageEventSignature.thirdPartyAppSignature);

            GroupLeaveParams groupLeaveParams = new GroupLeaveParams(GROUP);
            groupLeaveParams.senderId = member.userId;
            PreparedAction groupLeave = appOwner.chat.prepareGroupLeave(groupLeaveParams);
            assertEquals(GROUP, groupLeave.restConversationId);
            assertNotNull(groupLeave.actionSignatures.get(0).messageEventSignature.thirdPartyAppSignature);

            assertEquals(
                    ChatXdkException.Kind.INVALID_INPUT,
                    assertThrows(ChatXdkException.class, () -> appOwner.chat.prepareMessageDelete(
                            new MessageDeleteParams(GROUP, listOf("10"), true))).getKind());
            assertEquals(
                    ChatXdkException.Kind.INVALID_INPUT,
                    assertThrows(ChatXdkException.class, () -> appOwner.chat.prepareConversationArchive(
                            new ConversationArchiveParams(GROUP, true))).getKind());
            assertEquals(
                    ChatXdkException.Kind.INVALID_INPUT,
                    assertThrows(ChatXdkException.class, () -> appOwner.chat.prepareConversationDelete(
                            new ConversationDeleteParams(GROUP))).getKind());

            GroupJoinRequestParams joinParams = new GroupJoinRequestParams(GROUP);
            joinParams.token = "AbCdEf1234";
            PreparedAction joinAction = admin.chat.prepareGroupJoinRequest(joinParams);
            assertEquals("AbCdEf1234", joinAction.requestBody.get("token").asText());

            EncryptMessageParams wrongBusiness = new EncryptMessageParams("5002:5003", "not my chat");
            wrongBusiness.conversationKey = ckey;
            wrongBusiness.conversationKeyVersion = rotated.conversationKeyVersion;
            assertEquals(
                    ChatXdkException.Kind.INVALID_INPUT,
                    assertThrows(ChatXdkException.class, () -> admin.chat.encryptMessage(wrongBusiness)).getKind());
        }
    }
}
