import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.x.chatxdk.Chat;
import com.x.chatxdk.ChatXdkException;
import com.x.chatxdk.ChatXdkUtilities;
import com.x.chatxdk.Types.*;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStreamReader;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * JVM binding parity, cross-binding interop, and live-worker driver.
 */
public final class JvmParity {
    private static final String CLIENT_APP_ID = "900001";
    private static final ObjectMapper MAPPER = new ObjectMapper();

    public static void main(String[] args) throws Exception {
        if (args.length == 1 && "live-worker".equals(args[0])) {
            runLiveWorker();
            return;
        }
        if (args.length == 2 && "write".equals(args[0])) {
            writeBundle(args[1]);
            return;
        }
        if (args.length == 2 && "verify".equals(args[0])) {
            verifyBundle(args[1]);
            return;
        }
        System.err.println("Usage: JvmParity <write|verify> <path> | live-worker");
        System.exit(2);
    }

    private static byte[] b64Decode(String s) {
        int rem = s.length() % 4;
        if (rem != 0) {
            StringBuilder sb = new StringBuilder(s);
            for (int i = 0; i < 4 - rem; i++) sb.append('=');
            s = sb.toString();
        }
        return Base64.getDecoder().decode(s);
    }

    private static String b64Encode(byte[] data) {
        return Base64.getEncoder().encodeToString(data);
    }

    private static byte[] thriftString(int fieldId, String value) {
        byte[] raw = value.getBytes(StandardCharsets.UTF_8);
        ByteBuffer buf = ByteBuffer.allocate(7 + raw.length);
        buf.put((byte) 0x0b);
        buf.putShort((short) fieldId);
        buf.putInt(raw.length);
        buf.put(raw);
        return buf.array();
    }

    private static byte[] thriftStruct(int fieldId, byte[] body) {
        ByteBuffer buf = ByteBuffer.allocate(3 + body.length);
        buf.put((byte) 0x0c);
        buf.putShort((short) fieldId);
        buf.put(body);
        return buf.array();
    }

    private static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] p : parts) out.write(p, 0, p.length);
        return out.toByteArray();
    }

    private static String deliverSend(String eventB64, String seq) {
        return b64Encode(concat(thriftString(1, seq), b64Decode(eventB64)));
    }

    private static byte[] encodeSig(MessageEventSignature sig) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        if (sig.signature != null && !sig.signature.isEmpty()) {
            byte[] b = thriftString(1, sig.signature);
            out.write(b, 0, b.length);
        }
        if (sig.publicKeyVersion != null && !sig.publicKeyVersion.isEmpty()) {
            byte[] b = thriftString(2, sig.publicKeyVersion);
            out.write(b, 0, b.length);
        }
        if (sig.signatureVersion != null && !sig.signatureVersion.isEmpty()) {
            byte[] b = thriftString(3, sig.signatureVersion);
            out.write(b, 0, b.length);
        }
        if (sig.thirdPartyAppSignature != null) {
            ThirdPartyAppSignature a = sig.thirdPartyAppSignature;
            ByteArrayOutputStream inner = new ByteArrayOutputStream();
            if (a.clientApplicationId != null && !a.clientApplicationId.isEmpty()) {
                byte[] b = thriftString(1, a.clientApplicationId);
                inner.write(b, 0, b.length);
            }
            if (a.ownerUserId != null && !a.ownerUserId.isEmpty()) {
                byte[] b = thriftString(2, a.ownerUserId);
                inner.write(b, 0, b.length);
            }
            byte[] b3 = thriftString(3, a.signature);
            byte[] b4 = thriftString(4, a.publicKeyVersion);
            byte[] b5 = thriftString(5, a.signatureVersion);
            inner.write(b3, 0, b3.length);
            inner.write(b4, 0, b4.length);
            inner.write(b5, 0, b5.length);
            inner.write(0);
            byte[] s6 = thriftStruct(6, inner.toByteArray());
            out.write(s6, 0, s6.length);
        }
        out.write(0);
        return out.toByteArray();
    }

    private static String deliverAction(ActionSignature action, String senderId, String convId, String seq) {
        return b64Encode(concat(
                thriftString(1, seq),
                thriftString(2, action.messageId),
                thriftString(3, senderId),
                thriftString(4, convId),
                thriftString(6, "1700000000000"),
                thriftStruct(7, b64Decode(action.encodedMessageEventDetail)),
                thriftStruct(9, encodeSig(action.messageEventSignature)),
                new byte[]{0x00}
        ));
    }

    private static PublicKeyRecord parsePublicKeyRecord(JsonNode node) {
        PublicKeyRecord rec = new PublicKeyRecord(
                node.path("public_key_version").asText(""),
                node.path("public_key").asText(""),
                node.path("signing_public_key").asText(""),
                node.path("identity_public_key_signature").asText("")
        );
        JsonNode caNode = node.get("connected_apps");
        if (caNode != null && caNode.isArray()) {
            List<ConnectedApp> apps = new ArrayList<>();
            for (JsonNode item : caNode) {
                apps.add(new ConnectedApp(
                        item.path("client_app_id").asText(""),
                        item.path("owner_id").asText(""),
                        item.path("public_key").asText(""),
                        item.path("public_key_version").asText(""),
                        item.path("signing_public_key").asText(""),
                        item.path("identity_public_key_signature").asText("")
                ));
            }
            rec.withConnectedApps(apps);
        }
        if (node.hasNonNull("connected_apps_version")) {
            rec.connectedAppsVersion = node.get("connected_apps_version").asText();
        }
        if (node.hasNonNull("connected_apps_binding_signature")) {
            rec.connectedAppsBindingSignature = node.get("connected_apps_binding_signature").asText();
        }
        return rec;
    }

    private static Map<String, List<PublicKeyRecord>> parseRoster(JsonNode node) {
        Map<String, List<PublicKeyRecord>> roster = new HashMap<>();
        Iterator<Map.Entry<String, JsonNode>> it = node.fields();
        while (it.hasNext()) {
            Map.Entry<String, JsonNode> e = it.next();
            List<PublicKeyRecord> list = new ArrayList<>();
            for (JsonNode rec : e.getValue()) {
                list.add(parsePublicKeyRecord(rec));
            }
            roster.put(e.getKey(), list);
        }
        return roster;
    }

    private static void writeBundle(String outPath) throws Exception {
        try (Chat alice = new Chat(); Chat bob = new Chat(); Chat appOwner = new Chat()) {
            PublicKeyRegistration aliceReg = alice.generateKeypairs().publicKey;
            alice.setIdentity(new SetIdentityParams("1111", "1"));
            alice.setCacheKeys(true);

            PublicKeyRegistration bobReg = bob.generateKeypairs().publicKey;
            bob.setIdentity(new SetIdentityParams("2222", "1"));
            bob.setCacheKeys(true);

            PublicKeyRegistration appReg = appOwner.generateKeypairs().publicKey;
            appOwner.setIdentity(new SetIdentityParams("9999", "1").withClientAppId(CLIENT_APP_ID));
            appOwner.setCacheKeys(true);

            ConnectedApp appEntry = new ConnectedApp(
                    CLIENT_APP_ID, "9999", appReg.publicKey, "1",
                    appReg.signingPublicKey, appReg.identityPublicKeySignature);
            PublicKeyRecord aliceRec = new PublicKeyRecord(
                    "1", aliceReg.publicKey, aliceReg.signingPublicKey, aliceReg.identityPublicKeySignature)
                    .withConnectedApps(Collections.singletonList(appEntry));
            PublicKeyRecord bobRec = new PublicKeyRecord(
                    "1", bobReg.publicKey, bobReg.signingPublicKey, bobReg.identityPublicKeySignature);
            PublicKeyRecord appRec = new PublicKeyRecord(
                    "1", appReg.publicKey, appReg.signingPublicKey, appReg.identityPublicKeySignature);

            Map<String, List<PublicKeyRecord>> roster = new HashMap<>();
            roster.put("1111", Collections.singletonList(aliceRec));
            roster.put("2222", Collections.singletonList(bobRec));
            roster.put("9999", Collections.singletonList(appRec));
            alice.addPublicKeys(roster);
            bob.addPublicKeys(roster);
            appOwner.addPublicKeys(roster);

            PublicKeyInput aliceInput = new PublicKeyInput("1111", aliceReg.publicKey, "1");
            aliceInput.connectedApps = Collections.singletonList(appEntry);
            PublicKeyInput bobInput = new PublicKeyInput("2222", bobReg.publicKey, "1");
            PreparedConversationChange ck = alice.prepareConversationKeyChange(
                    new ConversationKeyChangeParams(Arrays.asList(aliceInput, bobInput)));
            String ckVer = ck.conversationKeyVersion;
            String ckEv = deliverAction(ck.actionSignatures.get(0), "1111", "1111:2222", "90010");

            DecryptEventsResult appInit = appOwner.decryptEvents(new DecryptEventsParams(Collections.singletonList(ckEv)));
            if (!appInit.errors.isEmpty() || !appInit.conversationKeys.keys.containsKey(ckVer)) {
                throw new RuntimeException("JVM appOwner failed initial CKCE decrypt: " + appInit.errors);
            }

            String directText = "Direct hello from jvm-ffi café";
            EncryptMessageParams m1Params = new EncryptMessageParams("1111:2222", directText);
            QuickReplyOptionsRequest qro = new QuickReplyOptionsRequest();
            qro.id = "qr-jvm";
            QuickReplyOption opt = new QuickReplyOption();
            opt.id = "1";
            opt.label = "Yes";
            qro.options = Collections.singletonList(opt);
            m1Params.quickReply = QuickReply.request(qro);
            m1Params.ctas = Collections.singletonList(new CallToAction("Open", "https://x.com"));
            SendPayload m1 = alice.encryptMessage(m1Params);
            String m1Ev = deliverSend(m1.eventB64, "90011");

            String r1Ev = deliverSend(alice.encryptReply(new EncryptReplyParams("1111:2222", "JVM reply", m1Ev)).eventB64, "90012");
            String rx1Ev = deliverSend(alice.encryptAddReaction(new EncryptReactionParams(m1Ev, "🔥")).eventB64, "90013");
            String ed1Ev = deliverSend(alice.encryptEdit(new EncryptEditParams(m1Ev, "Edited from jvm")).eventB64, "90014");
            String fw1Ev = deliverSend(alice.encryptForward(new EncryptForwardParams("1111:2222", "Forwarded from jvm")).eventB64, "90015");
            MarkConversationReadParams rdParams = new MarkConversationReadParams("1111:2222", "90011");
            rdParams.seenAtMsec = 1700000001000L;
            String rd1Ev = deliverAction(alice.prepareMarkConversationRead(rdParams).actionSignatures.get(0), "1111", "1111:2222", "90016");
            String ar1Ev = deliverAction(alice.prepareConversationArchive(new ConversationArchiveParams("1111:2222", true)).actionSignatures.get(0), "1111", "1111:2222", "90017");
            String mu1Ev = deliverAction(alice.prepareConversationMute(new ConversationMuteParams("1111:2222", true)).actionSignatures.get(0), "1111", "1111:1111", "90018");
            String tt1Ev = deliverAction(alice.prepareMessageTtlChange(new MessageTtlChangeParams("1111:2222", 60000L)).actionSignatures.get(0), "1111", "1111:2222", "90019");
            String sc1Ev = deliverAction(alice.prepareScreenCapture(new ScreenCaptureParams("1111:2222", ScreenCaptureChange.BlockingEnabled)).actionSignatures.get(0), "1111", "1111:2222", "90020");
            String dl1Ev = deliverAction(alice.prepareMessageDelete(new MessageDeleteParams("1111:2222", Collections.singletonList("90011"), false)).actionSignatures.get(0), "1111", "1111:2222", "90021");

            String appText = "Connected-app hello from jvm-ffi";
            String am1Ev = deliverSend(appOwner.encryptMessage(new EncryptMessageParams("1111:2222", appText)).eventB64, "90030");
            String arAppEv = deliverSend(appOwner.encryptReply(new EncryptReplyParams("1111:2222", "Connected-app reply", am1Ev)).eventB64, "90031");
            MarkConversationReadParams ardParams = new MarkConversationReadParams("1111:2222", "90030");
            ardParams.seenAtMsec = 1700000002000L;
            String ardEv = deliverAction(appOwner.prepareMarkConversationRead(ardParams).actionSignatures.get(0), "1111", "1111:2222", "90032");

            byte[] mediaPt = new byte[2048];
            for (int i = 0; i < mediaPt.length; i++) mediaPt[i] = (byte) ((i * 31 + 11) & 0xff);
            String mhk = "jvm-interop-media-1";
            String mediaSha = b64Encode(MessageDigest.getInstance("SHA-256").digest(mediaPt));
            EncryptMessageParams mmParams = new EncryptMessageParams("1111:2222", "jvm media");
            mmParams.attachments = Collections.singletonList(AttachmentDescriptor.media(
                    mhk, 100L, 100L, ChatXdkUtilities.encryptedFileSize(mediaPt.length),
                    "jvm.bin", 5, null, mediaSha));
            SendPayload mm = alice.encryptMessage(mmParams);
            String mmEv = deliverSend(mm.eventB64, "90040");
            byte[] mediaEnc = alice.encryptFile(new EncryptFileParams(mediaPt, mm.eventB64, mhk));
            byte[] standaloneKey = new byte[32];
            Arrays.fill(standaloneKey, (byte) 0x5A);
            byte[] standaloneEnc = alice.encryptFileWithKey(new EncryptFileWithKeyParams(mediaPt, standaloneKey));

            String gid = "g77777";
            GroupCreateParams gcParams = new GroupCreateParams(
                    Arrays.asList(new PublicKeyInput("1111", aliceReg.publicKey, "1"), bobInput),
                    gid, Arrays.asList("1111", "2222"), Collections.singletonList("1111"));
            gcParams.title = "JVM Group";
            PreparedConversationChange gc = alice.prepareGroupCreate(gcParams);
            List<String> gEvents = new ArrayList<>();
            for (int i = 0; i < gc.actionSignatures.size(); i++) {
                gEvents.add(deliverAction(gc.actionSignatures.get(i), "1111", gid, String.valueOf(91000 + i)));
            }
            String gText = "Group hello from jvm-ffi";
            gEvents.add(deliverSend(alice.encryptMessage(new EncryptMessageParams(gid, gText)).eventB64, "91010"));

            boolean gotInvalid = false;
            try {
                alice.setIdentity(new SetIdentityParams("not-numeric", "1"));
            } catch (ChatXdkException ex) {
                if (ex.getKind() == ChatXdkException.Kind.INVALID_INPUT) gotInvalid = true;
            }
            if (!gotInvalid) throw new RuntimeException("Expected INVALID_INPUT on non-numeric userId");

            String signedPayload = "chat-xdk-jvm-parity-payload-v1";
            byte[] sig = alice.sign(signedPayload.getBytes(StandardCharsets.UTF_8));

            ConversationParticipantKey bobEntry = null;
            for (ConversationParticipantKey k : ck.conversationParticipantKeys) {
                if ("2222".equals(k.userId)) {
                    bobEntry = k;
                    break;
                }
            }
            if (bobEntry == null) throw new RuntimeException("Missing Bob participant key");
            byte[] eciesPt = bob.decryptConversationKey(bobEntry.encryptedConversationKey);

            Map<String, Object> bundle = new LinkedHashMap<>();
            bundle.put("producer", "jvm-ffi");
            bundle.put("v1_send", true);
            bundle.put("alice_id", "1111");
            bundle.put("bob_id", "2222");
            bundle.put("app_owner_id", "9999");
            bundle.put("client_app_id", CLIENT_APP_ID);
            bundle.put("key_version", "1");
            bundle.put("alice_private_keys_b64", b64Encode(alice.exportKeys()));
            bundle.put("bob_private_keys_b64", b64Encode(bob.exportKeys()));
            bundle.put("app_owner_private_keys_b64", b64Encode(appOwner.exportKeys()));
            bundle.put("alice_public_key_record", aliceRec);
            bundle.put("bob_public_key_record", bobRec);
            bundle.put("app_owner_public_key_record", appRec);
            bundle.put("conversation_id", "1111:2222");
            bundle.put("conversation_key_version", ckVer);
            bundle.put("conversation_key_b64", b64Encode(eciesPt));
            bundle.put("ckce_event_b64", ckEv);
            bundle.put("direct_events", Arrays.asList(m1Ev, r1Ev, rx1Ev, ed1Ev, fw1Ev, rd1Ev, ar1Ev, mu1Ev, tt1Ev, sc1Ev, dl1Ev));
            bundle.put("direct_expected_text", directText);
            bundle.put("connected_app_events", Arrays.asList(am1Ev, arAppEv, ardEv));
            bundle.put("connected_app_expected_text", appText);
            bundle.put("media_event_b64", mmEv);
            bundle.put("media_hash_key", mhk);
            bundle.put("media_plaintext_b64", b64Encode(mediaPt));
            bundle.put("media_encrypted_b64", b64Encode(mediaEnc));
            bundle.put("standalone_key_b64", b64Encode(standaloneKey));
            bundle.put("standalone_encrypted_b64", b64Encode(standaloneEnc));
            bundle.put("group_id", gid);
            bundle.put("group_events", gEvents);
            bundle.put("group_expected_text", gText);
            bundle.put("ecies_plaintext_b64", b64Encode(eciesPt));
            bundle.put("ecies_ciphertext_for_bob_b64", bobEntry.encryptedConversationKey);
            bundle.put("secretbox_plaintext_b64", b64Encode("jvm-placeholder".getBytes(StandardCharsets.UTF_8)));
            bundle.put("secretbox_ciphertext_b64", "");
            bundle.put("signed_payload_utf8", signedPayload);
            bundle.put("alice_signature_b64", b64Encode(sig));

            MAPPER.writerWithDefaultPrettyPrinter().writeValue(new File(outPath), bundle);
            System.out.println("JVM wrote parity bundle to " + outPath);
        }
    }

    private static void verifyBundle(String inPath) throws Exception {
        JsonNode b = MAPPER.readTree(new File(inPath));
        String producer = b.get("producer").asText();
        String aliceId = b.get("alice_id").asText();
        String bobId = b.get("bob_id").asText();
        String appOwnerId = b.get("app_owner_id").asText();
        String clientAppId = b.get("client_app_id").asText();
        String keyVersion = b.get("key_version").asText();

        Map<String, List<PublicKeyRecord>> roster = new HashMap<>();
        roster.put(aliceId, Collections.singletonList(parsePublicKeyRecord(b.get("alice_public_key_record"))));
        roster.put(bobId, Collections.singletonList(parsePublicKeyRecord(b.get("bob_public_key_record"))));
        roster.put(appOwnerId, Collections.singletonList(parsePublicKeyRecord(b.get("app_owner_public_key_record"))));

        try (Chat bob = new Chat(); Chat app = new Chat(); Chat fresh = new Chat()) {
            bob.importKeys(new ImportKeysParams(b64Decode(b.get("bob_private_keys_b64").asText()), keyVersion));
            bob.setIdentity(new SetIdentityParams(bobId, keyVersion));
            bob.setCacheKeys(true);
            bob.addPublicKeys(roster);

            List<String> events = new ArrayList<>();
            events.add(b.get("ckce_event_b64").asText());
            List<String> directEvents = new ArrayList<>();
            for (JsonNode e : b.get("direct_events")) {
                events.add(e.asText());
                directEvents.add(e.asText());
            }
            for (JsonNode e : b.get("connected_app_events")) events.add(e.asText());
            events.add(b.get("media_event_b64").asText());

            DecryptEventsResult res = bob.decryptEvents(new DecryptEventsParams(events));
            if (!res.errors.isEmpty()) {
                throw new RuntimeException("JVM Bob failed decrypting " + producer + ": " + res.errors);
            }

            Map<String, byte[]> keysMap = res.conversationKeys.keys;
            byte[] expectedKey = b64Decode(b.get("conversation_key_b64").asText());
            byte[] actualKey = keysMap.get(b.get("conversation_key_version").asText());
            if (actualKey == null || !Arrays.equals(actualKey, expectedKey)) {
                throw new RuntimeException("JVM conversation key mismatch for " + producer);
            }

            Set<String> texts = new HashSet<>();
            for (DecryptedEvent item : res.events) {
                JsonNode ev = item.event;
                if ("Message".equals(ev.path("type").asText()) && ev.path("verified").asBoolean(false)) {
                    String tx = ev.path("content").path("text").asText(null);
                    if (tx != null) texts.add(tx);
                }
            }
            if (!texts.contains(b.get("direct_expected_text").asText())) {
                throw new RuntimeException("Missing direct text from " + producer);
            }
            if (!texts.contains(b.get("connected_app_expected_text").asText())) {
                throw new RuntimeException("Missing connected-app text from " + producer);
            }

            byte[] mediaPt = b64Decode(b.get("media_plaintext_b64").asText());
            byte[] decMedia = bob.decryptFile(new DecryptFileParams(
                    b64Decode(b.get("media_encrypted_b64").asText()),
                    b.get("media_event_b64").asText(),
                    keysMap,
                    b.get("media_hash_key").asText()));
            if (!Arrays.equals(decMedia, mediaPt)) {
                throw new RuntimeException("Media decrypt mismatch from " + producer);
            }

            byte[] decStandalone = bob.decryptFileWithKey(new DecryptFileWithKeyParams(
                    b64Decode(b.get("standalone_encrypted_b64").asText()),
                    b64Decode(b.get("standalone_key_b64").asText())));
            if (!Arrays.equals(decStandalone, mediaPt)) {
                throw new RuntimeException("Standalone file decrypt mismatch from " + producer);
            }

            List<String> gEvents = new ArrayList<>();
            for (JsonNode e : b.get("group_events")) gEvents.add(e.asText());
            DecryptEventsResult gres = bob.decryptEvents(new DecryptEventsParams(gEvents));
            if (!gres.errors.isEmpty()) {
                throw new RuntimeException("JVM group errors for " + producer + ": " + gres.errors);
            }
            Set<String> gtexts = new HashSet<>();
            for (DecryptedEvent item : gres.events) {
                if ("Message".equals(item.event.path("type").asText())) {
                    String tx = item.event.path("content").path("text").asText(null);
                    if (tx != null) gtexts.add(tx);
                }
            }
            if (!gtexts.contains(b.get("group_expected_text").asText())) {
                throw new RuntimeException("Missing group text from " + producer);
            }

            app.importKeys(new ImportKeysParams(b64Decode(b.get("app_owner_private_keys_b64").asText()), keyVersion));
            app.setIdentity(new SetIdentityParams(appOwnerId, keyVersion).withClientAppId(clientAppId));
            app.setCacheKeys(true);
            app.addPublicKeys(roster);
            DecryptEventsResult appRes = app.decryptEvents(new DecryptEventsParams(
                    Arrays.asList(b.get("ckce_event_b64").asText(), directEvents.get(0))));
            if (!appRes.errors.isEmpty()) {
                throw new RuntimeException("JVM connected-app errors for " + producer + ": " + appRes.errors);
            }

            boolean threwVerify = false;
            try {
                fresh.decryptEvent(new DecryptEventParams(directEvents.get(0), keysMap));
            } catch (ChatXdkException ex) {
                if (ex.getKind() == ChatXdkException.Kind.VERIFICATION) threwVerify = true;
            }
            if (!threwVerify) {
                throw new RuntimeException("Expected VERIFICATION exception without signing keys");
            }

            boolean sigOk = bob.verify(
                    b.get("alice_public_key_record").get("signing_public_key").asText(),
                    b64Decode(b.get("alice_signature_b64").asText()),
                    b.get("signed_payload_utf8").asText().getBytes(StandardCharsets.UTF_8));
            if (!sigOk) {
                throw new RuntimeException("Signature verify failed for " + producer);
            }
            System.out.println("JVM verified bundle from '" + producer + "' cleanly");
        }
    }

    private static String optStr(JsonNode n, String key) {
        JsonNode v = n.get(key);
        return (v != null && v.isTextual()) ? v.asText() : null;
    }

    private static List<String> strList(JsonNode n, String key) {
        List<String> out = new ArrayList<>();
        JsonNode v = n.get(key);
        if (v != null && v.isArray()) {
            for (JsonNode item : v) out.add(item.asText());
        }
        return out;
    }

    private static void runLiveWorker() throws Exception {
        Map<String, Chat> chats = new HashMap<>();
        int nextId = 1;
        BufferedReader reader = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        try {
            String line;
            while ((line = reader.readLine()) != null) {
                line = line.trim();
                if (line.isEmpty()) continue;
                ObjectNode resp = MAPPER.createObjectNode();
                try {
                    JsonNode req = MAPPER.readTree(line);
                    String op = req.get("op").asText();
                    Object result;
                    switch (op) {
                        case "create_chat": {
                            String cid = "c" + (nextId++);
                            Chat chat = new Chat();
                            boolean rejectUnverified = !req.has("reject_unverified") || req.get("reject_unverified").asBoolean(true);
                            chat.setRejectUnverified(rejectUnverified);
                            chat.setCacheKeys(true);
                            Map<String, String> genPk = null;
                            String priv = optStr(req, "private_keys_b64");
                            String kv = req.get("key_version").asText();
                            if (priv != null) {
                                chat.importKeys(new ImportKeysParams(b64Decode(priv), kv));
                            } else {
                                PublicKeyRegistration reg = chat.generateKeypairs().publicKey;
                                genPk = new HashMap<>();
                                genPk.put("public_key", reg.publicKey);
                                genPk.put("signing_public_key", reg.signingPublicKey);
                                genPk.put("identity_public_key_signature", reg.identityPublicKeySignature);
                            }
                            SetIdentityParams sid = new SetIdentityParams(req.get("user_id").asText(), kv);
                            String cap = optStr(req, "client_app_id");
                            if (cap != null) sid.withClientAppId(cap);
                            chat.setIdentity(sid);
                            if (req.hasNonNull("public_keys") && req.get("public_keys").isObject()) {
                                chat.addPublicKeys(parseRoster(req.get("public_keys")));
                            }
                            chats.put(cid, chat);
                            Map<String, Object> out = new HashMap<>();
                            out.put("chat_id", cid);
                            out.put("generated_public_key", genPk);
                            result = out;
                            break;
                        }
                        case "close_chat": {
                            Chat c = chats.remove(req.get("chat_id").asText());
                            if (c != null) c.close();
                            result = Collections.emptyMap();
                            break;
                        }
                        case "add_public_keys": {
                            chats.get(req.get("chat_id").asText()).addPublicKeys(parseRoster(req.get("public_keys")));
                            result = Collections.emptyMap();
                            break;
                        }
                        case "encrypted_file_size": {
                            result = Collections.singletonMap("encrypted_size", ChatXdkUtilities.encryptedFileSize(req.get("plaintext_size").asLong()));
                            break;
                        }
                        case "prepare_conversation_key_change": {
                            ConversationKeyChangeParams cp = new ConversationKeyChangeParams();
                            cp.conversationId = optStr(req, "conversation_id");
                            cp.memberIds = strList(req, "member_ids");
                            cp.senderId = optStr(req, "sender_id");
                            PreparedConversationChange p = chats.get(req.get("chat_id").asText()).prepareConversationKeyChange(cp);
                            Map<String, Object> out = new HashMap<>();
                            out.put("request_body", p.requestBody);
                            out.put("conversation_key_b64", b64Encode(p.conversationKey));
                            out.put("conversation_key_version", p.conversationKeyVersion);
                            result = out;
                            break;
                        }
                        case "encrypt_message": {
                            EncryptMessageParams ep = new EncryptMessageParams(req.get("conversation_id").asText(), req.get("text").asText());
                            ep.senderId = optStr(req, "sender_id");
                            String ckb64 = optStr(req, "conversation_key_b64");
                            if (ckb64 != null) ep.conversationKey = b64Decode(ckb64);
                            ep.conversationKeyVersion = optStr(req, "conversation_key_version");
                            if (req.hasNonNull("attachments") && req.get("attachments").isArray()) {
                                List<AttachmentDescriptor> atts = new ArrayList<>();
                                for (JsonNode a : req.get("attachments")) {
                                    atts.add(AttachmentDescriptor.media(
                                            a.get("media_hash_key").asText(),
                                            a.get("width").asLong(),
                                            a.get("height").asLong(),
                                            a.get("filesize_bytes").asLong(),
                                            a.get("filename").asText(),
                                            a.hasNonNull("media_type") ? a.get("media_type").asInt() : null,
                                            null,
                                            optStr(a, "plaintext_sha256")));
                                }
                                ep.attachments = atts;
                            }
                            SendPayload p = chats.get(req.get("chat_id").asText()).encryptMessage(ep);
                            Map<String, Object> out = new HashMap<>();
                            out.put("request_body", p.requestBody);
                            out.put("event_b64", p.eventB64);
                            result = out;
                            break;
                        }
                        case "encrypt_file": {
                            byte[] enc = chats.get(req.get("chat_id").asText()).encryptFile(new EncryptFileParams(
                                    b64Decode(req.get("plaintext_b64").asText()),
                                    req.get("event_b64").asText(),
                                    req.get("media_hash_key").asText()));
                            result = Collections.singletonMap("ciphertext_b64", b64Encode(enc));
                            break;
                        }
                        case "decrypt_file": {
                            Map<String, byte[]> ckm = new HashMap<>();
                            if (req.hasNonNull("conversation_keys")) {
                                Iterator<Map.Entry<String, JsonNode>> it = req.get("conversation_keys").fields();
                                while (it.hasNext()) {
                                    Map.Entry<String, JsonNode> e = it.next();
                                    ckm.put(e.getKey(), b64Decode(e.getValue().asText()));
                                }
                            }
                            byte[] dec = chats.get(req.get("chat_id").asText()).decryptFile(new DecryptFileParams(
                                    b64Decode(req.get("ciphertext_b64").asText()),
                                    req.get("event_b64").asText(),
                                    ckm,
                                    req.get("media_hash_key").asText()));
                            result = Collections.singletonMap("plaintext_b64", b64Encode(dec));
                            break;
                        }
                        case "encrypt_reply": {
                            SendPayload p = chats.get(req.get("chat_id").asText()).encryptReply(new EncryptReplyParams(
                                    req.get("conversation_id").asText(), req.get("text").asText(), req.get("reply_to_event").asText()));
                            result = Collections.singletonMap("request_body", p.requestBody);
                            break;
                        }
                        case "encrypt_reaction": {
                            Chat c = chats.get(req.get("chat_id").asText());
                            EncryptReactionParams rp = new EncryptReactionParams(req.get("target_event").asText(), req.get("emoji").asText());
                            SendPayload p = req.get("add").asBoolean() ? c.encryptAddReaction(rp) : c.encryptRemoveReaction(rp);
                            result = Collections.singletonMap("request_body", p.requestBody);
                            break;
                        }
                        case "encrypt_edit": {
                            SendPayload p = chats.get(req.get("chat_id").asText()).encryptEdit(new EncryptEditParams(
                                    req.get("target_event").asText(), req.get("text").asText()));
                            result = Collections.singletonMap("request_body", p.requestBody);
                            break;
                        }
                        case "prepare_message_delete": {
                            MessageDeleteParams dp = new MessageDeleteParams(req.get("conversation_id").asText(), strList(req, "sequence_ids"), req.get("delete_for_all").asBoolean());
                            dp.senderId = optStr(req, "sender_id");
                            result = Collections.singletonMap("request_body", chats.get(req.get("chat_id").asText()).prepareMessageDelete(dp).requestBody);
                            break;
                        }
                        case "prepare_conversation_archive": {
                            ConversationArchiveParams ap = new ConversationArchiveParams(req.get("conversation_id").asText(), req.get("archived").asBoolean());
                            ap.senderId = optStr(req, "sender_id");
                            result = Collections.singletonMap("request_body", chats.get(req.get("chat_id").asText()).prepareConversationArchive(ap).requestBody);
                            break;
                        }
                        case "prepare_message_ttl_change": {
                            MessageTtlChangeParams tp = new MessageTtlChangeParams(req.get("conversation_id").asText(), req.get("ttl_msec").asLong());
                            tp.senderId = optStr(req, "sender_id");
                            result = Collections.singletonMap("request_body", chats.get(req.get("chat_id").asText()).prepareMessageTtlChange(tp).requestBody);
                            break;
                        }
                        case "prepare_message_ttl_remove": {
                            MessageTtlRemoveParams tp = new MessageTtlRemoveParams(req.get("conversation_id").asText());
                            tp.senderId = optStr(req, "sender_id");
                            result = Collections.singletonMap("request_body", chats.get(req.get("chat_id").asText()).prepareMessageTtlRemove(tp).requestBody);
                            break;
                        }
                        case "prepare_screen_capture": {
                            ScreenCaptureParams sp = new ScreenCaptureParams(req.get("conversation_id").asText(), ScreenCaptureChange.valueOf(req.get("change").asText()));
                            sp.senderId = optStr(req, "sender_id");
                            result = Collections.singletonMap("request_body", chats.get(req.get("chat_id").asText()).prepareScreenCapture(sp).requestBody);
                            break;
                        }
                        case "prepare_conversation_mute": {
                            ConversationMuteParams mp = new ConversationMuteParams(req.get("conversation_id").asText(), req.get("muted").asBoolean());
                            mp.senderId = optStr(req, "sender_id");
                            result = Collections.singletonMap("request_body", chats.get(req.get("chat_id").asText()).prepareConversationMute(mp).requestBody);
                            break;
                        }
                        case "prepare_mark_conversation_read": {
                            MarkConversationReadParams rp = new MarkConversationReadParams(req.get("conversation_id").asText(), req.get("seen_until_sequence_id").asText());
                            rp.senderId = optStr(req, "sender_id");
                            result = Collections.singletonMap("request_body", chats.get(req.get("chat_id").asText()).prepareMarkConversationRead(rp).requestBody);
                            break;
                        }
                        case "prepare_conversation_delete": {
                            ConversationDeleteParams dp = new ConversationDeleteParams(req.get("conversation_id").asText());
                            dp.senderId = optStr(req, "sender_id");
                            result = Collections.singletonMap("request_body", chats.get(req.get("chat_id").asText()).prepareConversationDelete(dp).requestBody);
                            break;
                        }
                        case "prepare_group_create": {
                            GroupCreateParams gp = new GroupCreateParams(req.get("conversation_id").asText(), strList(req, "member_ids"), strList(req, "admin_ids"));
                            gp.title = optStr(req, "title");
                            gp.senderId = optStr(req, "sender_id");
                            PreparedConversationChange p = chats.get(req.get("chat_id").asText()).prepareGroupCreate(gp);
                            Map<String, Object> out = new HashMap<>();
                            out.put("request_body", p.requestBody);
                            out.put("conversation_key_b64", b64Encode(p.conversationKey));
                            out.put("conversation_key_version", p.conversationKeyVersion);
                            result = out;
                            break;
                        }
                        case "prepare_group_title_change": {
                            GroupTitleChangeParams tp = new GroupTitleChangeParams(req.get("conversation_id").asText(), req.get("new_title").asText());
                            tp.senderId = optStr(req, "sender_id");
                            String ckb64 = optStr(req, "conversation_key_b64");
                            if (ckb64 != null) tp.conversationKey = b64Decode(ckb64);
                            tp.conversationKeyVersion = optStr(req, "conversation_key_version");
                            result = Collections.singletonMap("request_body", chats.get(req.get("chat_id").asText()).prepareGroupTitleChange(tp).requestBody);
                            break;
                        }
                        case "prepare_group_description_change": {
                            GroupDescriptionChangeParams dp = new GroupDescriptionChangeParams(req.get("conversation_id").asText(), req.get("new_description").asText());
                            dp.senderId = optStr(req, "sender_id");
                            String ckb64 = optStr(req, "conversation_key_b64");
                            if (ckb64 != null) dp.conversationKey = b64Decode(ckb64);
                            dp.conversationKeyVersion = optStr(req, "conversation_key_version");
                            result = Collections.singletonMap("request_body", chats.get(req.get("chat_id").asText()).prepareGroupDescriptionChange(dp).requestBody);
                            break;
                        }
                        case "prepare_group_admins_add": {
                            GroupAdminsAddParams ap = new GroupAdminsAddParams(req.get("conversation_id").asText(), strList(req, "user_ids"));
                            ap.senderId = optStr(req, "sender_id");
                            result = Collections.singletonMap("request_body", chats.get(req.get("chat_id").asText()).prepareGroupAdminsAdd(ap).requestBody);
                            break;
                        }
                        case "prepare_group_admins_remove": {
                            GroupAdminsRemoveParams ap = new GroupAdminsRemoveParams(req.get("conversation_id").asText(), strList(req, "user_ids"));
                            ap.senderId = optStr(req, "sender_id");
                            result = Collections.singletonMap("request_body", chats.get(req.get("chat_id").asText()).prepareGroupAdminsRemove(ap).requestBody);
                            break;
                        }
                        case "prepare_group_invite_enable": {
                            GroupInviteEnableParams ip = new GroupInviteEnableParams(req.get("conversation_id").asText(), req.get("invite_url").asText());
                            ip.senderId = optStr(req, "sender_id");
                            result = Collections.singletonMap("request_body", chats.get(req.get("chat_id").asText()).prepareGroupInviteEnable(ip).requestBody);
                            break;
                        }
                        case "prepare_group_invite_disable": {
                            GroupInviteDisableParams ip = new GroupInviteDisableParams(req.get("conversation_id").asText());
                            ip.senderId = optStr(req, "sender_id");
                            result = Collections.singletonMap("request_body", chats.get(req.get("chat_id").asText()).prepareGroupInviteDisable(ip).requestBody);
                            break;
                        }
                        case "prepare_group_members_remove": {
                            GroupMembersRemoveParams rp = new GroupMembersRemoveParams(null, req.get("conversation_id").asText(), strList(req, "user_ids"));
                            rp.remainingMemberIds = strList(req, "remaining_member_ids");
                            rp.title = optStr(req, "title");
                            rp.description = optStr(req, "description");
                            rp.senderId = optStr(req, "sender_id");
                            PreparedConversationChange p = chats.get(req.get("chat_id").asText()).prepareGroupMembersRemove(rp);
                            Map<String, Object> out = new HashMap<>();
                            out.put("request_body", p.requestBody);
                            out.put("conversation_key_b64", b64Encode(p.conversationKey));
                            out.put("conversation_key_version", p.conversationKeyVersion);
                            result = out;
                            break;
                        }
                        case "prepare_group_members_change": {
                            GroupMembersChangeParams mp = new GroupMembersChangeParams(
                                    null,
                                    req.get("conversation_id").asText(),
                                    strList(req, "new_member_ids"),
                                    strList(req, "current_member_ids"),
                                    strList(req, "current_admin_ids"),
                                    strList(req, "current_pending_member_ids"));
                            mp.currentTitle = optStr(req, "current_title");
                            mp.currentDescription = optStr(req, "current_description");
                            mp.senderId = optStr(req, "sender_id");
                            PreparedConversationChange p = chats.get(req.get("chat_id").asText()).prepareGroupMembersChange(mp);
                            Map<String, Object> out = new HashMap<>();
                            out.put("request_body", p.requestBody);
                            out.put("conversation_key_b64", b64Encode(p.conversationKey));
                            out.put("conversation_key_version", p.conversationKeyVersion);
                            result = out;
                            break;
                        }
                        case "prepare_group_leave": {
                            GroupLeaveParams lp = new GroupLeaveParams(req.get("conversation_id").asText());
                            lp.senderId = optStr(req, "sender_id");
                            result = Collections.singletonMap("request_body", chats.get(req.get("chat_id").asText()).prepareGroupLeave(lp).requestBody);
                            break;
                        }
                        case "decrypt_events": {
                            DecryptEventsResult res = chats.get(req.get("chat_id").asText()).decryptEvents(new DecryptEventsParams(strList(req, "events")));
                            Map<String, String> keysB64 = new HashMap<>();
                            for (Map.Entry<String, byte[]> kv : res.conversationKeys.keys.entrySet()) {
                                keysB64.put(kv.getKey(), b64Encode(kv.getValue()));
                            }
                            List<Map<String, Object>> evs = new ArrayList<>();
                            for (DecryptedEvent item : res.events) {
                                Map<String, Object> m = new HashMap<>();
                                m.put("event", item.event);
                                m.put("original_b64", item.originalB64);
                                evs.add(m);
                            }
                            Map<String, Object> out = new HashMap<>();
                            out.put("events", evs);
                            out.put("conversation_keys", Collections.singletonMap("keys", keysB64));
                            out.put("unverified_key_changes", res.unverifiedKeyChanges);
                            out.put("undecryptable_key_changes", res.undecryptableKeyChanges);
                            out.put("errors", res.errors);
                            result = out;
                            break;
                        }
                        case "decrypt_event_strict": {
                            try (Chat fresh = new Chat()) {
                                fresh.setRejectUnverified(true);
                                Map<String, byte[]> ckm = null;
                                if (req.hasNonNull("conversation_keys")) {
                                    ckm = new HashMap<>();
                                    Iterator<Map.Entry<String, JsonNode>> it = req.get("conversation_keys").fields();
                                    while (it.hasNext()) {
                                        Map.Entry<String, JsonNode> e = it.next();
                                        ckm.put(e.getKey(), b64Decode(e.getValue().asText()));
                                    }
                                }
                                boolean rejected = false;
                                String err = null;
                                try {
                                    fresh.decryptEvent(new DecryptEventParams(req.get("event_b64").asText(), ckm));
                                } catch (ChatXdkException ex) {
                                    if (ex.getKind() == ChatXdkException.Kind.VERIFICATION) {
                                        rejected = true;
                                        err = ex.getMessage();
                                    } else {
                                        throw ex;
                                    }
                                }
                                Map<String, Object> out = new HashMap<>();
                                out.put("rejected", rejected);
                                out.put("error", err);
                                result = out;
                            }
                            break;
                        }
                        default:
                            throw new IllegalArgumentException("Unknown op: " + op);
                    }
                    resp.put("ok", true);
                    resp.set("result", MAPPER.valueToTree(result));
                } catch (Throwable ex) {
                    resp.put("ok", false);
                    resp.put("error", ex.getClass().getSimpleName() + ": " + ex.getMessage());
                }
                System.out.println(MAPPER.writeValueAsString(resp));
                System.out.flush();
            }
        } finally {
            for (Chat c : chats.values()) {
                try { c.close(); } catch (Throwable ignored) {}
            }
        }
    }
}
