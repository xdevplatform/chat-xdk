package com.x.chatxdk;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.jna.Memory;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.PointerByReference;
import com.x.chatxdk.Types.*;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.function.Function;

/**
 * The main X Chat encryption SDK (JNA &#8594; {@code chat_xdk_ffi}).
 *
 * <p>Wraps the Rust {@code chat_xdk_core} library and provides the operations exposed by the SDK:
 *
 * <ul>
 *   <li>Key generation and Juicebox-backed storage ({@link #generateKeypairs}, {@link #setup}, {@link #unlock})</li>
 *   <li>Other users' public keys ({@link #setResolvePublicKeys}, {@link #addPublicKeys}, {@link #missingPublicKeys})</li>
 *   <li>Event decryption ({@link #extractConversationKeys}, {@link #decryptEvents}, {@link #decryptEvent})</li>
 *   <li>Signed conversation-key changes ({@link #prepareConversationKeyChange}, {@link #prepareGroupCreate}, {@link #prepareGroupMembersChange})</li>
 *   <li>Group metadata decryption with the conversation key ({@link #decrypt})</li>
 *   <li>Message / reaction / reply encryption ({@link #encryptMessage}, etc.)</li>
 *   <li>File encryption ({@link #encryptFile}, {@link #decryptFile}, {@link #fileEncryptor}, {@link #fileDecryptor})</li>
 *   <li>Stateless helpers on {@link ChatXdkUtilities} (base64/hex, MIME, image dimensions)</li>
 * </ul>
 *
 * <p>Always {@link #close} the instance when finished to release native resources.
 *
 * <p>Its methods may be called from several threads at once; {@link #close} must not race them.
 */
public final class Chat implements AutoCloseable {

    /**
     * Frees a native Chat handle. Registered with {@link NativeCleaner}; the cleaner
     * runs a registered action at most once, so an explicit {@code close()} and
     * the GC backstop can never double-free.
     *
     * <p>An object becomes phantom-reachable as soon as its last use passes —
     * even while one of its methods is still executing native code — so every
     * method that passes {@code handle} to the native library calls
     * {@link NativeCleaner#reachabilityFence} on {@code this} in a {@code finally}
     * block, keeping the cleaner from freeing the handle mid-call.
     */
    private static final class FreeHandle implements Runnable {
        private final Pointer handle;

        FreeHandle(Pointer handle) {
            this.handle = handle;
        }

        @Override
        public void run() {
            ChatNative.INSTANCE.chat_xdk_free(handle);
        }
    }

    private Pointer handle;
    private boolean disposed;
    private final NativeCleaner.Cleanable cleanable;

    /** The resolver {@link #setResolvePublicKeys} set, or null. */
    private volatile PublicKeyResolver publicKeyResolver;

    /** The resolver {@link #setResolveConversationKeys} set, or null. */
    private volatile ConversationKeyResolver conversationKeyResolver;

    /**
     * Create a Chat SDK instance without a Juicebox config, which manages its keys with
     * {@link #importKeys} and {@link #generateKeypairs} alone or takes its config later from
     * {@link #updateConfig}. Until then {@link #setup}, {@link #unlock}, {@link #changePin} and
     * {@link #delete} throw a {@link ChatXdkException} of kind
     * {@link ChatXdkException.Kind#INVALID_STATE}.
     */
    public Chat() {
        this(null, null, null, null);
    }

    /**
     * Create a Chat SDK instance that keeps its keys in Juicebox, with the Juicebox configuration
     * JSON the X API returns. {@link #setup}, {@link #unlock}, {@link #changePin} and
     * {@link #delete} use it; {@link #updateConfig} replaces it.
     *
     * @throws ChatXdkException if the configuration is not a Juicebox config (kind
     *     {@code INVALID_INPUT}), or is empty or blank (kind {@code INVALID_STATE}, the error a chat
     *     without a config gives its Juicebox calls).
     */
    public Chat(String juiceboxConfigJson) {
        this(Objects.requireNonNull(juiceboxConfigJson, "juiceboxConfigJson"), null, null, null);
    }

    /**
     * For this repository's tests: a chat that reads its feature switches from
     * {@code featureEndpoint} within {@code featureTimeout}, again {@code featureRefresh} after
     * each answer, or from the default endpoint when {@code featureEndpoint} is null.
     */
    Chat(String juiceboxConfigJson, String featureEndpoint, Duration featureTimeout, Duration featureRefresh) {
        PointerByReference out = new PointerByReference();
        if (juiceboxConfigJson == null) {
            FfiStrings.consume(ChatNative.INSTANCE.chat_xdk_new(null, out));
        } else {
            try (Memory config = FfiStrings.utf8(juiceboxConfigJson)) {
                FfiStrings.consume(ChatNative.INSTANCE.chat_xdk_new(config, out));
            }
        }
        handle = out.getValue();
        cleanable = NativeCleaner.register(this, new FreeHandle(handle));
        if (featureEndpoint != null) {
            configureFeatures(featureEndpoint, featureTimeout, featureRefresh);
        }
        FeatureFetch.start(this);
    }

    /**
     * Free the native handle, releasing all unmanaged resources. Idempotent.
     */
    @Override
    public void close() {
        if (!disposed) {
            disposed = true;
            handle = null;
            cleanable.clean();
        }
    }

    private void throwIfDisposed() {
        if (disposed || handle == null) {
            throw new IllegalStateException("Chat is closed");
        }
    }

    /**
     * @return true when both identity and signing keys are loaded in memory.
     */
    public boolean isUnlocked() {
        throwIfDisposed();
        try {
            return FfiStrings.consumeBool(ChatNative.INSTANCE.chat_xdk_is_unlocked(handle));
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
    }

    /**
     * @return true when the identity key is loaded (sufficient for decryption).
     */
    public boolean hasIdentityKey() {
        throwIfDisposed();
        try {
            return FfiStrings.consumeBool(ChatNative.INSTANCE.chat_xdk_has_identity_key(handle));
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
    }

    /**
     * When {@code reject} is true — the default — {@link #decryptEvent} throws
     * {@link ChatXdkException} for any signed event whose signature cannot be verified
     * (invalid, missing, or no matching signing key) instead of returning it with
     * {@code verified: false}.
     *
     * @param reject whether to reject events with unverifiable signatures.
     */
    public void setRejectUnverified(boolean reject) {
        throwIfDisposed();
        try {
            FfiStrings.consume(ChatNative.INSTANCE.chat_xdk_set_reject_unverified(handle, reject ? 1 : 0));
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
    }

    /**
     * Set the session identity: the owner's user id and signing-key version, used
     * as the defaults wherever a params class' {@code senderId} / {@code signingKeyVersion}
     * is left null. A resolved default and an explicitly passed value produce
     * byte-identical signed output for the same logical inputs. The signing-key
     * version is the {@code public_key_version} returned when the keys were
     * registered. The chat then reads its feature switches for this sender's
     * bucket, the last four digits of the user id.
     */
    public void setIdentity(SetIdentityParams parameters) {
        throwIfDisposed();
        Objects.requireNonNull(parameters, "parameters");
        ObjectNode n = ChatJson.MAPPER.createObjectNode();
        n.put("user_id", parameters.userId);
        n.put("signing_key_version", parameters.signingKeyVersion);
        try (Memory j = FfiStrings.utf8(n.toString())) {
            FfiStrings.consume(ChatNative.INSTANCE.chat_xdk_set_identity(handle, j));
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
        FeatureFetch.start(this);
    }

    /**
     * Enable or disable the conversation-key cache (off by default; setting a public-key
     * resolver with {@link #setResolvePublicKeys} turns it on).
     *
     * <p>While enabled, the cache keeps, per conversation, the key of every key change
     * whose signature verified in {@link #decryptEvents} or {@link #decryptEvent}, and
     * the key of every key change this chat prepared
     * ({@link #prepareConversationKeyChange}, {@link #prepareGroupCreate},
     * {@link #prepareGroupMembersChange} or {@link #prepareGroupMembersRemove}). A call
     * that omits its conversation key reads it from there: the encrypt methods and the
     * title, description and avatar changes use the conversation's newest key, and
     * {@link #decryptEvent}, {@link #decryptFile} and {@link #fileDecryptor} the key at
     * the version the event names. Disabling clears the cache.
     *
     * <p>A prepared key is cached when the prepare call returns, before its request is
     * sent. If the X API rejects the request, no one else holds that key: prepare the
     * change again, or pass the key to encrypt with explicitly, until a newer key change
     * verifies.
     */
    public void setCacheKeys(boolean enabled) {
        throwIfDisposed();
        try {
            FfiStrings.consume(ChatNative.INSTANCE.chat_xdk_set_cache_keys(handle, enabled ? 1 : 0));
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
    }

    private void configureFeatures(String endpoint, Duration timeout, Duration refresh) {
        try (Memory e = FfiStrings.utf8(endpoint)) {
            FfiStrings.consume(FeatureNative.INSTANCE.chat_xdk_internal_feature_configure(
                    handle, e, timeout.toMillis(), refresh.toMillis()));
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
    }

    /**
     * Start this chat's reads of the feature switches for its identity: the GET to perform as
     * JSON, or an empty string when there is none to perform.
     */
    String startFeatures() {
        try {
            return FfiStrings.consume(FeatureNative.INSTANCE.chat_xdk_internal_feature_start(handle));
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
    }

    /**
     * Store signing keys to use when a decrypt call's params leave {@code signingKeys}
     * null (or empty). Each call replaces the previous set; add to it with
     * {@link #addSigningKeys} or {@link #addPublicKeys}. Only these three calls populate the
     * store — a key carried inside an event is never trusted for verification.
     */
    public void setSigningKeys(List<SigningKeyEntry> keys) throws Exception {
        throwIfDisposed();
        String json = ChatJson.MAPPER.writeValueAsString(keys);
        try (Memory j = FfiStrings.utf8(json)) {
            FfiStrings.consume(ChatNative.INSTANCE.chat_xdk_set_signing_keys(handle, j));
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
    }

    /**
     * Add signing keys to the set {@link #setSigningKeys} stores, keeping the keys it
     * holds: an entry replaces the stored entry of the same
     * {@link SigningKeyEntry#userId} and {@link SigningKeyEntry#publicKeyVersion}, and
     * any other is added.
     */
    public void addSigningKeys(List<SigningKeyEntry> keys) throws Exception {
        throwIfDisposed();
        String json = ChatJson.MAPPER.writeValueAsString(keys);
        try (Memory j = FfiStrings.utf8(json)) {
            FfiStrings.consume(ChatNative.INSTANCE.chat_xdk_add_signing_keys(handle, j));
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
    }

    /**
     * Add users' public keys to the stored signing keys, as {@link #addSigningKeys} adds entries:
     * {@code records} holds, by user id, the records {@code GET /2/users/{id}/public_keys}
     * returns for that user.
     *
     * <p>The decrypt calls verify with the stored keys when they are passed no signing keys, and
     * {@link #prepareConversationKeyChange}, {@link #prepareGroupCreate},
     * {@link #prepareGroupMembersChange} and {@link #prepareGroupMembersRemove} read their
     * members' identity keys from them when they are passed no public keys. A record without a
     * key version, an identity key or a signing key is left out. Null adds nothing.
     */
    public void addPublicKeys(Map<String, List<PublicKeyRecord>> records) throws Exception {
        throwIfDisposed();
        if (records == null) {
            return;
        }
        String json = ChatJson.MAPPER.writeValueAsString(records);
        try (Memory j = FfiStrings.utf8(json)) {
            FfiStrings.consume(ChatNative.INSTANCE.chat_xdk_add_public_keys(handle, j));
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
    }

    /**
     * The users whose public keys {@code result} was missing: the sender of each event in
     * {@link DecryptEventsResult#missingSigningKeys}, once each, in batch order. Fetch their keys
     * ({@code GET /2/users/{id}/public_keys}), add them with {@link #addPublicKeys}, and decrypt
     * the batch again; a resolver ({@link #setResolvePublicKeys}) does this for you.
     *
     * <p>A key this call returned a user for is not asked for again for a minute: a lookup that
     * did not bring the key is not repeated with every batch. A key that arrives is no longer
     * missing, and a key version not asked for before is asked for at once.
     */
    public List<String> missingPublicKeys(DecryptEventsResult result) throws Exception {
        throwIfDisposed();
        Objects.requireNonNull(result, "result");
        String json = ChatJson.MAPPER.writeValueAsString(
                result.missingSigningKeys == null ? Collections.emptyMap() : result.missingSigningKeys);
        try (Memory j = FfiStrings.utf8(json)) {
            return parseUserIds(
                    FfiStrings.consume(ChatNative.INSTANCE.chat_xdk_missing_public_keys(handle, j)));
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
    }

    /**
     * The users whose public keys a prepare call that makes a conversation key would be missing:
     * the members it encrypts its key to who have no stored key with a valid identity binding.
     * {@code call} names the prepare call and {@code paramsJson} is its params document. Empty
     * when the params pass public keys. A user this call returned is not returned again for a
     * minute while no key of that user is stored.
     */
    List<String> missingPublicKeysFor(String call, String paramsJson) throws Exception {
        throwIfDisposed();
        try (Memory c = FfiStrings.utf8(call);
                Memory j = FfiStrings.utf8(paramsJson)) {
            return parseUserIds(FfiStrings.consume(
                    ChatNative.INSTANCE.chat_xdk_missing_public_keys_for(handle, c, j)));
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
    }

    /**
     * Set the resolver that fetches users' public keys, or remove it with null. With a resolver
     * set:
     *
     * <ul>
     *   <li>{@link #decryptEvents}, when it is passed no signing keys, calls the resolver for
     *       {@link #missingPublicKeys} of its result, adds what it returns with
     *       {@link #addPublicKeys}, and decrypts the batch once more.</li>
     *   <li>{@link #prepareConversationKeyChange}, {@link #prepareGroupCreate},
     *       {@link #prepareGroupMembersChange} and {@link #prepareGroupMembersRemove}, when they
     *       are passed no public keys, call it for the members whose keys are not stored and add
     *       what it returns before they read the stored keys.</li>
     * </ul>
     *
     * <p>The resolver runs on the calling thread, and an exception it throws is thrown by the
     * call that ran it. A lookup that did not bring the key it was made for is not repeated for a
     * minute, so the resolver is not called again for a key it cannot find.
     *
     * <p>Setting a resolver turns the key cache on ({@link #setCacheKeys}); removing it leaves
     * the cache on.
     */
    public void setResolvePublicKeys(PublicKeyResolver resolver) {
        throwIfDisposed();
        if (resolver != null) {
            setCacheKeys(true);
        }
        publicKeyResolver = resolver;
    }

    /**
     * Before a prepare call that passes no public keys, fetch the keys of the members it lacks
     * through the resolver and store them. {@code call} names the prepare call, {@code publicKeys}
     * are the public keys its params pass, and {@code paramsJson} is its params document.
     */
    private void resolvePublicKeysFor(String call, List<PublicKeyInput> publicKeys, String paramsJson)
            throws Exception {
        PublicKeyResolver resolver = publicKeyResolver;
        if (resolver == null || (publicKeys != null && !publicKeys.isEmpty())) {
            return;
        }
        List<String> missing = missingPublicKeysFor(call, paramsJson);
        if (!missing.isEmpty()) {
            addPublicKeys(resolver.resolve(missing));
        }
    }

    /**
     * Set the resolver that fetches conversation keys from
     * {@code GET /2/chat/conversations/:id/keys}, or remove it with null.
     * Setting a resolver turns the key cache on ({@link #setCacheKeys}).
     */
    public void setResolveConversationKeys(ConversationKeyResolver resolver) {
        throwIfDisposed();
        if (resolver != null) {
            setCacheKeys(true);
        }
        conversationKeyResolver = resolver;
    }

    private AddConversationKeysResult parseAddConversationKeysResult(String resultJson) throws Exception {
        JsonNode root = ChatJson.MAPPER.readTree(resultJson);
        AddConversationKeysResult out = new AddConversationKeysResult();
        out.conversationKeys = parseConversationKeyBundle(root.get("conversation_keys"));
        Map<String, String> errors = new HashMap<>();
        JsonNode errNode = root.get("errors");
        if (errNode != null && errNode.isObject()) {
            Iterator<Map.Entry<String, JsonNode>> fields = errNode.fields();
            while (fields.hasNext()) {
                Map.Entry<String, JsonNode> e = fields.next();
                errors.put(e.getKey(), e.getValue().asText(""));
            }
        }
        out.errors = errors;
        out.unverifiedKeyChanges =
                parseIndexed(root.get("unverified_key_changes"), UnverifiedKeyChange.class);
        out.undecryptableKeyChanges =
                parseIndexed(root.get("undecryptable_key_changes"), UndecryptableKeyChange.class);
        out.rejectedSigningKeys = parseIndexed(root.get("rejected_signing_keys"), RejectedSigningKey.class);
        out.missingSigningKeys = parseIndexed(root.get("missing_signing_keys"), MissingSigningKey.class);
        return out;
    }

    private AddConversationKeysResult addConversationKeysJsonInternal(String json) throws Exception {
        throwIfDisposed();
        AddConversationKeysResult out;
        try (Memory j = FfiStrings.utf8(json)) {
            out = parseAddConversationKeysResult(
                    FfiStrings.consume(ChatNative.INSTANCE.chat_xdk_add_conversation_keys(handle, j)));
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
        PublicKeyResolver pkResolver = publicKeyResolver;
        if (pkResolver != null && out.missingSigningKeys != null && !out.missingSigningKeys.isEmpty()) {
            String missingJson = ChatJson.MAPPER.writeValueAsString(out.missingSigningKeys);
            List<String> missing;
            try (Memory mj = FfiStrings.utf8(missingJson)) {
                missing = parseUserIds(FfiStrings.consume(
                        ChatNative.INSTANCE.chat_xdk_missing_public_keys(handle, mj)));
            } finally {
                NativeCleaner.reachabilityFence(this);
            }
            if (!missing.isEmpty()) {
                addPublicKeys(pkResolver.resolve(missing));
                try (Memory j = FfiStrings.utf8(json)) {
                    out = parseAddConversationKeysResult(FfiStrings.consume(
                            ChatNative.INSTANCE.chat_xdk_add_conversation_keys(handle, j)));
                } finally {
                    NativeCleaner.reachabilityFence(this);
                }
            }
        }
        return out;
    }

    /**
     * Verify and store conversation key records from {@code GET /2/chat/conversations/:id/keys}.
     */
    public AddConversationKeysResult addConversationKeys(List<ConversationKeyRecord> records)
            throws Exception {
        String json = records == null ? "[]" : ChatJson.MAPPER.writeValueAsString(records);
        return addConversationKeysJsonInternal(json);
    }

    /**
     * Verify and store conversation keys directly from a raw
     * {@code GET /2/chat/conversations/:id/keys} JSON response body (including 200-with-errors
     * responses omitting {@code data}) or JSON array of records.
     */
    public AddConversationKeysResult addConversationKeysJson(String responseJson) throws Exception {
        String json = (responseJson == null || responseJson.isEmpty()) ? "[]" : responseJson;
        return addConversationKeysJsonInternal(json);
    }

    /**
     * Conversation keys missing from a {@link #decryptEvents} result, grouped by REST-format
     * conversation id to deduplicated valid key versions.
     */
    public Map<String, List<String>> missingConversationKeys(DecryptEventsResult result)
            throws Exception {
        throwIfDisposed();
        Objects.requireNonNull(result, "result");
        String json = ChatJson.MAPPER.writeValueAsString(
                result.missingConversationKeys == null
                        ? Collections.emptyMap()
                        : result.missingConversationKeys);
        String outJson;
        try (Memory j = FfiStrings.utf8(json)) {
            outJson = FfiStrings.consume(
                    ChatNative.INSTANCE.chat_xdk_missing_conversation_keys(handle, j));
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
        JsonNode root = ChatJson.MAPPER.readTree(outJson);
        Map<String, List<String>> out = new LinkedHashMap<>();
        if (root != null && root.isObject()) {
            Iterator<Map.Entry<String, JsonNode>> fields = root.fields();
            while (fields.hasNext()) {
                Map.Entry<String, JsonNode> e = fields.next();
                List<String> versions = new ArrayList<>();
                if (e.getValue() != null && e.getValue().isArray()) {
                    for (JsonNode v : e.getValue()) {
                        versions.add(v.asText());
                    }
                }
                out.put(e.getKey(), versions);
            }
        }
        return out;
    }

    /**
     * Force-fetch conversation keys via the registered {@link ConversationKeyResolver} (bypassing
     * cooldown and chunking {@code keyVersions} in batches of 20), verify them, and store them.
     */
    public AddConversationKeysResult refreshConversationKeys(
            String conversationId, List<String> keyVersions) throws Exception {
        throwIfDisposed();
        Objects.requireNonNull(conversationId, "conversationId");
        ConversationKeyResolver resolver = conversationKeyResolver;
        if (resolver == null) {
            throw new ChatXdkException(
                    ChatXdkException.Kind.INVALID_STATE,
                    "cannot refresh conversation keys without a resolve_conversation_keys hook; pass keys directly or call setResolveConversationKeys");
        }
        String planJson;
        if (keyVersions == null) {
            try (Memory cid = FfiStrings.utf8(conversationId)) {
                planJson = FfiStrings.consume(
                        ChatNative.INSTANCE.chat_xdk_prepare_conversation_keys_refresh(handle, cid, null));
            } finally {
                NativeCleaner.reachabilityFence(this);
            }
        } else {
            String versJson = ChatJson.MAPPER.writeValueAsString(keyVersions);
            try (Memory cid = FfiStrings.utf8(conversationId);
                    Memory vj = FfiStrings.utf8(versJson)) {
                planJson = FfiStrings.consume(
                        ChatNative.INSTANCE.chat_xdk_prepare_conversation_keys_refresh(handle, cid, vj));
            } finally {
                NativeCleaner.reachabilityFence(this);
            }
        }
        JsonNode plan = ChatJson.MAPPER.readTree(planJson);
        String restId = plan.path("conversation_id").asText();
        List<ConversationKeyRecord> allRecords = new ArrayList<>();
        JsonNode batches = plan.get("chunks");
        if (batches != null && batches.isArray()) {
            for (JsonNode batchNode : batches) {
                List<String> batch = new ArrayList<>();
                if (batchNode != null && batchNode.isArray()) {
                    for (JsonNode v : batchNode) {
                        batch.add(v.asText());
                    }
                }
                List<ConversationKeyRecord> fetched = resolver.resolve(restId, batch);
                if (fetched != null) {
                    allRecords.addAll(fetched);
                }
            }
        }
        return addConversationKeys(allRecords);
    }

    /**
     * Force-fetch public keys via the registered {@link PublicKeyResolver}, bypassing cooldown.
     */
    public void refreshPublicKeys(List<String> userIds) throws Exception {
        throwIfDisposed();
        if (userIds == null || userIds.isEmpty()) {
            return;
        }
        PublicKeyResolver resolver = publicKeyResolver;
        if (resolver == null) {
            throw new ChatXdkException(
                    ChatXdkException.Kind.INVALID_STATE,
                    "cannot refresh public keys without a resolve_public_keys hook; call addPublicKeys or setResolvePublicKeys");
        }
        String json = ChatJson.MAPPER.writeValueAsString(userIds);
        try (Memory j = FfiStrings.utf8(json)) {
            FfiStrings.consume(ChatNative.INSTANCE.chat_xdk_clear_public_key_lookups(handle, j));
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
        addPublicKeys(resolver.resolve(userIds));
    }

    private ObjectNode buildRecoverSendJson(
            RecoverSendParams parameters,
            List<ConversationKeyRecord> resolvedKeys,
            boolean publicKeysRefreshed) {
        ObjectNode n = ChatJson.MAPPER.createObjectNode();
        n.put("conversation_id", parameters.conversationId);
        n.put("problem", parameters.problem);
        if (parameters.memberIds != null) {
            n.set("member_ids", ChatJson.MAPPER.valueToTree(parameters.memberIds));
        }
        List<ConversationKeyRecord> keys =
                resolvedKeys != null ? resolvedKeys : parameters.conversationKeys;
        if (keys != null) {
            n.set("conversation_keys", ChatJson.MAPPER.valueToTree(keys));
        }
        if (parameters.publicKeys != null) {
            n.set("public_keys", ChatJson.MAPPER.valueToTree(parameters.publicKeys));
        } else if (publicKeysRefreshed) {
            n.set("public_keys", ChatJson.MAPPER.createObjectNode());
        }
        if (parameters.senderId != null) {
            n.put("sender_id", parameters.senderId);
        }
        if (parameters.signingKeyVersion != null) {
            n.put("signing_key_version", parameters.signingKeyVersion);
        }
        if (parameters.conversationKeyVersion != null) {
            n.put("conversation_key_version", parameters.conversationKeyVersion);
        }
        return n;
    }

    /**
     * Recover from a {@code POST /2/chat/conversations/:id/messages} send problem
     * ({@code conversation-key-out-of-date} or {@code recipient-key-changed}).
     */
    public SendRecovery recoverSend(RecoverSendParams parameters) throws Exception {
        throwIfDisposed();
        Objects.requireNonNull(parameters, "parameters");
        String initialJson = ChatJson.MAPPER.writeValueAsString(
                buildRecoverSendJson(parameters, null, false));
        String planJson;
        try (Memory j = FfiStrings.utf8(initialJson)) {
            planJson = FfiStrings.consume(ChatNative.INSTANCE.chat_xdk_prepare_send_recovery(handle, j));
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
        JsonNode plan = ChatJson.MAPPER.readTree(planJson);
        List<ConversationKeyRecord> resolvedKeys = null;
        if (plan.path("fetch_conversation_keys").asBoolean(false)) {
            ConversationKeyResolver resolver = conversationKeyResolver;
            if (resolver == null) {
                throw new ChatXdkException(
                        ChatXdkException.Kind.INVALID_STATE,
                        "cannot recover from conversation-key-out-of-date without conversationKeys or a setResolveConversationKeys resolver");
            }
            resolvedKeys = resolver.resolve(
                    plan.path("conversation_id").asText(), Collections.<String>emptyList());
            if (resolvedKeys == null) {
                resolvedKeys = Collections.emptyList();
            }
        }
        boolean publicKeysRefreshed = false;
        JsonNode needPk = plan.get("fetch_public_keys");
        if (needPk != null && needPk.isArray() && needPk.size() > 0) {
            if (publicKeyResolver == null) {
                throw new ChatXdkException(
                        ChatXdkException.Kind.INVALID_STATE,
                        "cannot recover from recipient-key-changed without publicKeys or a setResolvePublicKeys resolver");
            }
            List<String> uids = new ArrayList<>();
            for (JsonNode uid : needPk) {
                uids.add(uid.asText());
            }
            refreshPublicKeys(uids);
            publicKeysRefreshed = true;
        }
        List<ConversationKeyRecord> effectiveKeys =
                resolvedKeys != null ? resolvedKeys : parameters.conversationKeys;
        if (effectiveKeys != null && !effectiveKeys.isEmpty() && publicKeyResolver != null) {
            addConversationKeys(effectiveKeys);
        }
        String finalJson = ChatJson.MAPPER.writeValueAsString(
                buildRecoverSendJson(parameters, resolvedKeys, publicKeysRefreshed));
        String outJson;
        try (Memory j = FfiStrings.utf8(finalJson)) {
            outJson = FfiStrings.consume(ChatNative.INSTANCE.chat_xdk_recover_send(handle, j));
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
        JsonNode root = ChatJson.MAPPER.readTree(outJson);
        SendRecovery out = new SendRecovery();
        out.action = root.path("action").asText("");
        out.conversationKeyVersion = root.path("conversation_key_version").asText("");
        if (root.hasNonNull("conversation_keys")) {
            out.conversationKeys = parseAddConversationKeysResult(
                    ChatJson.MAPPER.writeValueAsString(root.get("conversation_keys")));
        }
        if (root.hasNonNull("key_change")) {
            out.keyChange = ChatJson.MAPPER.treeToValue(
                    root.get("key_change"), PreparedConversationChange.class);
        }
        return out;
    }

    private void resolveConversationKeyFor(String conversationId) throws Exception {
        ConversationKeyResolver resolver = conversationKeyResolver;
        if (resolver == null || conversationId == null || conversationId.isEmpty()) {
            return;
        }
        String restJson;
        try (Memory cid = FfiStrings.utf8(conversationId)) {
            restJson = FfiStrings.consume(
                    ChatNative.INSTANCE.chat_xdk_needs_conversation_key(handle, cid, null));
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
        JsonNode restNode = ChatJson.MAPPER.readTree(restJson);
        if (restNode == null || restNode.isNull()) {
            return;
        }
        addConversationKeys(resolver.resolve(restNode.asText(), Collections.<String>emptyList()));
    }

    private void resolveConversationKeyForEvent(String eventB64) throws Exception {
        ConversationKeyResolver resolver = conversationKeyResolver;
        if (resolver == null || eventB64 == null || eventB64.isEmpty()) {
            return;
        }
        String needJson;
        try (Memory ev = FfiStrings.utf8(eventB64)) {
            needJson = FfiStrings.consume(
                    ChatNative.INSTANCE.chat_xdk_needs_conversation_key_for_event(handle, ev));
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
        JsonNode needNode = ChatJson.MAPPER.readTree(needJson);
        if (needNode == null || needNode.isNull()) {
            return;
        }
        String restId = needNode.path("conversation_id").asText();
        String ver = needNode.path("conversation_key_version").asText();
        addConversationKeys(resolver.resolve(restId, Collections.singletonList(ver)));
    }

    private void resolveConversationKeyForEventUnchecked(String eventB64) {
        try {
            resolveConversationKeyForEvent(eventB64);
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    /** Clear all key material from memory without touching Juicebox. */
    public void lock() {
        throwIfDisposed();
        try {
            FfiStrings.consume(ChatNative.INSTANCE.chat_xdk_lock(handle));
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
    }

    /**
     * Set or replace the Juicebox configuration: on first boot, for a chat created without one,
     * or whenever the X API issues fresh short-lived auth tokens.
     *
     * @param configJson Juicebox configuration JSON from the X API.
     */
    public void updateConfig(String configJson) {
        throwIfDisposed();
        try (Memory cfg = FfiStrings.utf8(configJson)) {
            FfiStrings.consume(ChatNative.INSTANCE.chat_xdk_update_config(handle, cfg));
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
    }

    /**
     * Pass {@code bytes} to {@code call} in native memory that is wiped once the call returns:
     * the copy of a PIN never outlives the call.
     */
    private static <T> T withSecret(byte[] bytes, Function<Memory, T> call) {
        Objects.requireNonNull(bytes, "pin");
        if (bytes.length == 0) {
            // A zero-length Memory cannot be allocated; the native side treats
            // NULL with length 0 as an empty PIN.
            return call.apply(null);
        }
        try (Memory m = new Memory(bytes.length)) {
            m.write(0, bytes, 0, bytes.length);
            try {
                return call.apply(m);
            } finally {
                m.clear();
            }
        }
    }

    /**
     * Register the SDK's keys with Juicebox under {@code pin} (first-time setup).
     * Call {@link #generateKeypairs} and POST the result to the X API first,
     * then call this to persist the keys under the user's PIN. Needs a chat created
     * with a Juicebox configuration.
     *
     * @param pin The user's PIN as bytes, which you can zero once the call returns.
     * @return The user's public keys to upload to the X API.
     */
    public PublicKeys setup(byte[] pin) throws Exception {
        throwIfDisposed();
        try {
            String json = FfiStrings.consume(withSecret(pin,
                    p -> ChatNative.INSTANCE.chat_xdk_setup(handle, p, pin.length)));
            return ChatJson.MAPPER.readValue(json, PublicKeys.class);
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
    }

    /**
     * Recover keys from Juicebox with {@code pin} and load them into memory.
     * Call on every startup after the user enters their PIN. A wrong PIN throws a
     * {@link ChatXdkException} of kind {@link ChatXdkException.Kind#INVALID_PIN}.
     *
     * @param pin The user's PIN as bytes, which you can zero once the call returns.
     */
    public void unlock(byte[] pin) {
        throwIfDisposed();
        try {
            FfiStrings.consume(withSecret(pin,
                    p -> ChatNative.INSTANCE.chat_xdk_unlock(handle, p, pin.length)));
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
    }

    /**
     * Delete the user's keys from Juicebox and lock the SDK.
     * Irreversible — the user loses access to their encrypted message history.
     */
    public void delete() {
        throwIfDisposed();
        try {
            FfiStrings.consume(ChatNative.INSTANCE.chat_xdk_delete(handle));
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
    }

    /**
     * Re-register keys under a new PIN, unlocking with the old one first. Both PINs are bytes
     * you can zero once the call returns.
     */
    public void changePin(byte[] oldPin, byte[] newPin) {
        throwIfDisposed();
        Objects.requireNonNull(newPin, "newPin");
        try {
            FfiStrings.consume(withSecret(oldPin, o -> withSecret(newPin,
                    n -> ChatNative.INSTANCE.chat_xdk_change_pin(handle, o, oldPin.length, n, newPin.length))));
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
    }

    /** {@link #setup} on the common fork-join pool. */
    public CompletableFuture<PublicKeys> setupAsync(byte[] pin) {
        return CompletableFuture.supplyAsync(() -> {
            try {
                return setup(pin);
            } catch (RuntimeException e) {
                throw e;
            } catch (Exception e) {
                throw new CompletionException(e);
            }
        });
    }

    /** {@link #unlock} on the common fork-join pool. */
    public CompletableFuture<Void> unlockAsync(byte[] pin) {
        return CompletableFuture.runAsync(() -> unlock(pin));
    }

    /** {@link #delete} on the common fork-join pool. */
    public CompletableFuture<Void> deleteAsync() {
        return CompletableFuture.runAsync(this::delete);
    }

    /** {@link #changePin} on the common fork-join pool. */
    public CompletableFuture<Void> changePinAsync(byte[] oldPin, byte[] newPin) {
        return CompletableFuture.runAsync(() -> changePin(oldPin, newPin));
    }

    /**
     * Generate new identity + signing keypairs and return the registration payload.
     * POST the payload to {@code POST /2/users/:id/public_keys} before calling
     * {@link #setup}. No signing-key version is set: after registering the keys,
     * call {@link #setIdentity} with the {@code public_key_version} the
     * registration returns.
     */
    public PublicKeyRegistrationPayload generateKeypairs() throws Exception {
        throwIfDisposed();
        try {
            String json = FfiStrings.consume(ChatNative.INSTANCE.chat_xdk_generate_keypairs(handle));
            return ChatJson.MAPPER.readValue(json, PublicKeyRegistrationPayload.class);
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
    }

    /** Get the user's current public keys (requires keys to be loaded). */
    public PublicKeys getPublicKeys() throws Exception {
        throwIfDisposed();
        try {
            String json = FfiStrings.consume(ChatNative.INSTANCE.chat_xdk_get_public_keys(handle));
            return ChatJson.MAPPER.readValue(json, PublicKeys.class);
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
    }

    /**
     * Get the fingerprint of the loaded identity public key.
     * Returns a URL-safe base64 SHA-256 of the SPKI-encoded key —
     * suitable for out-of-band verification by the user.
     */
    public String getPublicKeyFingerprint() {
        throwIfDisposed();
        try {
            return FfiStrings.consume(ChatNative.INSTANCE.chat_xdk_get_public_key_fingerprint(handle));
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
    }

    /**
     * Export private keys as raw bytes for a secure backup: 32 bytes for the identity key, 64 with
     * the signing key. Throws a {@link ChatXdkException} of kind
     * {@link ChatXdkException.Kind#INVALID_STATE} when no identity key is loaded.
     * These are raw secret key bytes — store with extreme care.
     */
    public byte[] exportKeys() {
        throwIfDisposed();
        try {
            String b64 = FfiStrings.consume(ChatNative.INSTANCE.chat_xdk_export_keys(handle));
            return Base64.getDecoder().decode(b64);
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
    }

    /**
     * Import private keys from the byte array {@link #exportKeys} produced: 32 bytes (identity
     * only) or 64 bytes (identity + signing). When {@link ImportKeysParams#signingKeyVersion} is
     * set (the {@code public_key_version} returned when the keys were registered), it is recorded
     * as well, so participant-key filtering and the session signing-key version are set in one
     * call. The key bytes are passed to the native side directly, never copied into a string.
     */
    public void importKeys(ImportKeysParams parameters) {
        throwIfDisposed();
        Objects.requireNonNull(parameters, "parameters");
        byte[] keys = parameters.keys == null ? new byte[0] : parameters.keys;
        ObjectNode n = ChatJson.MAPPER.createObjectNode();
        if (parameters.signingKeyVersion != null) {
            n.put("signing_key_version", parameters.signingKeyVersion);
        }
        FfiResult.ByValue r;
        try (Memory j = FfiStrings.utf8(n.toString())) {
            if (keys.length == 0) {
                // A zero-length Memory cannot be allocated; the native side
                // treats NULL + length 0 as an empty key blob.
                r = ChatNative.INSTANCE.chat_xdk_import_keys(handle, null, 0, j);
            } else {
                try (Memory m = new Memory(keys.length)) {
                    m.write(0, keys, 0, keys.length);
                    try {
                        r = ChatNative.INSTANCE.chat_xdk_import_keys(handle, m, keys.length, j);
                    } finally {
                        m.clear();
                    }
                }
            }
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
        FfiStrings.consume(r);
    }

    /**
     * Extract and decrypt conversation keys from raw {@code KeyChange} event strings.
     *
     * @param events Base64-encoded raw event strings received from the webhook.
     *     Pass only {@code KeyChange} events — other event types are ignored.
     * @return Decrypted keys and {@link ConversationKeyBundle#latestVersion}; signatures are not
     *     checked. {@link ConversationKeyBundle#latestVersion} is the batch's highest key version
     *     when every event belongs to one conversation, and null when they belong to more than
     *     one: read {@link ConversationKeyBundle#latestVersions}. Pass
     *     {@link ConversationKeyBundle#keys} to {@link #decryptEvent}.
     */
    public ConversationKeyBundle extractConversationKeys(List<String> events) throws Exception {
        throwIfDisposed();
        String eventsJson = ChatJson.MAPPER.writeValueAsString(events);
        try (Memory ev = FfiStrings.utf8(eventsJson)) {
            String resultJson =
                    FfiStrings.consume(ChatNative.INSTANCE.chat_xdk_extract_conversation_keys(handle, ev));
            return parseConversationKeyBundle(ChatJson.MAPPER.readTree(resultJson));
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
    }

    /**
     * Decrypt a webhook event and return it as a {@link JsonNode}.
     *
     * <p>Under the default reject-unverified policy, a signed event with no usable signing key
     * (passed or stored via {@link #setSigningKeys} and {@link #addSigningKeys}) throws; only
     * after {@link #setRejectUnverified}(false) are such events returned with
     * {@code verified: false}.
     * A member removal's title and description, re-encrypted under the new key, aren't changes:
     * they throw a {@link ChatXdkException} of kind {@code INVALID_INPUT} under either policy.
     *
     * <p>A key change that verifies is recorded as {@link #decryptEvents} records it: while the
     * key cache is on ({@link #setCacheKeys}), its key is cached, so later calls that omit their
     * conversation key resolve it.
     *
     * @return A {@link JsonNode} with a {@code "type"} field indicating the event kind
     *     ({@code "Message"}, {@code "KeyChange"}, {@code "GroupChange"}, etc.).
     */
    public JsonNode decryptEvent(DecryptEventParams parameters) throws Exception {
        throwIfDisposed();
        Objects.requireNonNull(parameters, "parameters");
        ObjectNode n = ChatJson.MAPPER.createObjectNode();
        n.put("event_b64", parameters.eventB64);
        n.set("conversation_keys", conversationKeysJson(parameters.conversationKeys));
        if (parameters.signingKeys != null) {
            n.set("signing_keys", ChatJson.MAPPER.valueToTree(parameters.signingKeys));
        }
        try (Memory j = FfiStrings.utf8(ChatJson.MAPPER.writeValueAsString(n))) {
            String resultJson = FfiStrings.consume(ChatNative.INSTANCE.chat_xdk_decrypt_event(handle, j));
            return ChatJson.MAPPER.readTree(resultJson);
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
    }

    /**
     * Decrypt a batch of webhook events in one call. Keys are extracted from {@code KeyChange} events in the batch;
     * failures are recorded in {@link DecryptEventsResult#errors} — this method never throws per-event.
     * A member removal's title and description, re-encrypted under the new key, aren't changes:
     * they are recorded there too.
     *
     * <p>The signing keys must include those of every member who signed a key change in the batch,
     * whether or not that member sent a message in it: a recent key change whose signature does not
     * verify has its key dropped, and every message under that key then fails.
     * {@link DecryptEventsResult#unverifiedKeyChanges} holds each such key change with why it did
     * not verify and, when its signer's key was missing, the {@link UnverifiedKeyChange#senderId}
     * and {@link UnverifiedKeyChange#publicKeyVersion} to fetch: add that user's public keys and
     * decrypt again. {@link DecryptEventsResult#undecryptableKeyChanges} holds each key change
     * whose key this chat could not decrypt, and {@link DecryptEventsResult#rejectedSigningKeys}
     * each signing key left out because its identity binding does not verify.
     *
     * <p>{@link DecryptEventsResult#missingSigningKeys} holds, for each event of any signed type
     * whose sender's signing key the call did not have, the user and key version to fetch.
     * With a resolver set ({@link #setResolvePublicKeys}) and no signing keys passed, this call
     * fetches them itself: it calls the resolver once for {@link #missingPublicKeys} of the
     * result, adds the records it returns with {@link #addPublicKeys}, and decrypts the batch
     * once more. The result is that second decrypt's, so it still lists the keys the resolver
     * did not bring. An exception the resolver throws is thrown by this call.
     *
     * <p>For a batch whose events belong to more than one conversation, read
     * {@link ConversationKeyBundle#keysByConversation} and
     * {@link ConversationKeyBundle#latestVersions} by conversation id:
     * {@link ConversationKeyBundle#latestVersion} is null for such a batch.
     */
    public DecryptEventsResult decryptEvents(DecryptEventsParams parameters) throws Exception {
        throwIfDisposed();
        Objects.requireNonNull(parameters, "parameters");
        DecryptEventsResult result = decryptEventsOnce(parameters);
        PublicKeyResolver pkResolver = publicKeyResolver;
        ConversationKeyResolver ckResolver = conversationKeyResolver;
        for (int pass = 0; pass < 2; pass++) {
            boolean fetched = false;
            if (pkResolver != null
                    && (parameters.signingKeys == null || parameters.signingKeys.isEmpty())) {
                List<String> missing = missingPublicKeys(result);
                if (!missing.isEmpty()) {
                    addPublicKeys(pkResolver.resolve(missing));
                    fetched = true;
                }
            }
            if (ckResolver != null) {
                Map<String, List<String>> missingKeys = missingConversationKeys(result);
                for (Map.Entry<String, List<String>> entry : missingKeys.entrySet()) {
                    List<String> versions = entry.getValue();
                    for (int i = 0; i < versions.size(); i += 20) {
                        int end = Math.min(i + 20, versions.size());
                        addConversationKeys(
                                ckResolver.resolve(entry.getKey(), versions.subList(i, end)));
                        fetched = true;
                    }
                }
            }
            if (!fetched) {
                break;
            }
            result = decryptEventsOnce(parameters);
        }
        return result;
    }

    /** Decrypt a batch with the signing keys the params pass, or the stored ones when they pass none. */
    private DecryptEventsResult decryptEventsOnce(DecryptEventsParams parameters) throws Exception {
        ObjectNode n = ChatJson.MAPPER.createObjectNode();
        n.set("events", ChatJson.MAPPER.valueToTree(parameters.events == null ? Collections.emptyList() : parameters.events));
        if (parameters.signingKeys != null) {
            n.set("signing_keys", ChatJson.MAPPER.valueToTree(parameters.signingKeys));
        }
        try (Memory j = FfiStrings.utf8(ChatJson.MAPPER.writeValueAsString(n))) {
            String resultJson = FfiStrings.consume(ChatNative.INSTANCE.chat_xdk_decrypt_events(handle, j));
            JsonNode root = ChatJson.MAPPER.readTree(resultJson);
            DecryptEventsResult out = new DecryptEventsResult();
            List<DecryptedEvent> events = new ArrayList<>();
            JsonNode arr = root.get("events");
            if (arr != null && arr.isArray()) {
                for (JsonNode el : arr) {
                    DecryptedEvent decrypted = new DecryptedEvent();
                    decrypted.event = el.get("event");
                    if (el.hasNonNull("original_b64")) {
                        decrypted.originalB64 = el.get("original_b64").asText();
                    }
                    events.add(decrypted);
                }
            }
            out.events = events;
            out.conversationKeys = parseConversationKeyBundle(root.get("conversation_keys"));
            Map<String, String> errors = new HashMap<>();
            JsonNode errNode = root.get("errors");
            if (errNode != null && errNode.isObject()) {
                errNode.fields().forEachRemaining(e -> errors.put(e.getKey(), e.getValue().asText("")));
            }
            out.errors = errors;
            out.unverifiedKeyChanges =
                    parseIndexed(root.get("unverified_key_changes"), UnverifiedKeyChange.class);
            out.undecryptableKeyChanges =
                    parseIndexed(root.get("undecryptable_key_changes"), UndecryptableKeyChange.class);
            out.rejectedSigningKeys = parseIndexed(root.get("rejected_signing_keys"), RejectedSigningKey.class);
            out.missingSigningKeys = parseIndexed(root.get("missing_signing_keys"), MissingSigningKey.class);
            out.missingConversationKeys =
                    parseIndexed(root.get("missing_conversation_keys"), MissingConversationKey.class);
            return out;
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
    }

    /**
     * Prepare a signed conversation-key change, ready to send to the X API.
     *
     * <p>Use this to start a one-to-one or rotate an existing conversation's key
     * (one-to-one or group). Creating a group or adding members requires a paired
     * group signature as well — use {@link #prepareGroupCreate} or
     * {@link #prepareGroupMembersChange} for those.
     *
     * <p>Leave {@code conversationId} null on a one-to-one to derive the canonical
     * id from the two participants; pass the existing id for a group rotation.
     *
     * <p>With no {@code publicKeys}, the call encrypts the new key to the stored public keys
     * ({@link #addPublicKeys}) of {@code memberIds}, or, when {@code conversationId} names a
     * one-to-one, by its id or by the other user's id, of its two users. It throws a
     * {@link ChatXdkException} of kind {@code INVALID_INPUT} naming each member who has no
     * stored key. With a resolver set ({@link #setResolvePublicKeys}), it first calls the
     * resolver for those members and adds the records it returns.
     *
     * <p>While the key cache is on ({@link #setCacheKeys}), the new key is cached when
     * the call returns.
     */
    public PreparedConversationChange prepareConversationKeyChange(ConversationKeyChangeParams parameters)
            throws Exception {
        throwIfDisposed();
        String paramsJson = buildPrepareConversationKeyChangeJson(parameters);
        resolvePublicKeysFor("conversation_key_change", parameters.publicKeys, paramsJson);
        return callPrepare(paramsJson, ChatNative.INSTANCE::chat_xdk_prepare_conversation_key_change);
    }

    /**
     * Prepare a signed group member-add change for the updated roster, ready to send to the X API.
     *
     * <p>Use this when adding members to an existing group. Creating the group is
     * {@link #prepareGroupCreate}; a key rotation without a roster change is
     * {@link #prepareConversationKeyChange}.
     *
     * <p>Emits two action signatures: a conversation-key change and the member add.
     * The current title and description are plaintext: the call encrypts each under the
     * new conversation key, signs the ciphertext, and returns it as
     * {@code encryptedTitle} and {@code encryptedDescription}. The current avatar URL is
     * signed as is.
     *
     * <p>With no {@code publicKeys}, the call encrypts the new key to the stored public keys
     * ({@link #addPublicKeys}) of {@code currentMemberIds} and {@code newMemberIds}, and throws
     * a {@link ChatXdkException} of kind {@code INVALID_INPUT} naming each member who has no
     * stored key. With a resolver set ({@link #setResolvePublicKeys}), it first calls the
     * resolver for those members and adds the records it returns.
     *
     * <p>While the key cache is on ({@link #setCacheKeys}), the new key is cached when
     * the call returns.
     */
    public PreparedConversationChange prepareGroupMembersChange(GroupMembersChangeParams parameters)
            throws Exception {
        throwIfDisposed();
        String paramsJson = buildPrepareGroupMembersChangeJson(parameters);
        resolvePublicKeysFor("group_members_change", parameters.publicKeys, paramsJson);
        return callPrepare(paramsJson, ChatNative.INSTANCE::chat_xdk_prepare_group_members_change);
    }

    /**
     * Prepare a signed group create for the new roster, ready to send to the X API.
     *
     * <p>Use this once, when creating a group (the conversation id is the g-prefixed
     * id minted by the initialize endpoint). Later key rotations use
     * {@link #prepareConversationKeyChange}; roster additions use
     * {@link #prepareGroupMembersChange}.
     *
     * <p>Emits two action signatures: a conversation-key change and the group create.
     * The title is plaintext: the call encrypts it under the new conversation key,
     * signs the ciphertext, and returns it as {@code encryptedTitle}, the
     * {@code group_name} the create request sends. A create sets no avatar; set it
     * afterwards with {@link #prepareGroupAvatarChange}.
     *
     * <p>With no {@code publicKeys}, the call encrypts the new key to the stored public keys
     * ({@link #addPublicKeys}) of {@code memberIds} and {@code adminIds}, and throws a
     * {@link ChatXdkException} of kind {@code INVALID_INPUT} naming each member who has no
     * stored key. With a resolver set ({@link #setResolvePublicKeys}), it first calls the
     * resolver for those members and adds the records it returns.
     *
     * <p>While the key cache is on ({@link #setCacheKeys}), the new key is cached when
     * the call returns.
     */
    public PreparedConversationChange prepareGroupCreate(GroupCreateParams parameters)
            throws Exception {
        throwIfDisposed();
        String paramsJson = buildPrepareGroupCreateJson(parameters);
        resolvePublicKeysFor("group_create", parameters.publicKeys, paramsJson);
        return callPrepare(paramsJson, ChatNative.INSTANCE::chat_xdk_prepare_group_create);
    }

    /**
     * Build the signed action for deleting messages from a conversation: the
     * request's {@code action_signatures}, one entry.
     *
     * <p>A delete is a signed plaintext event, not an encrypted message, so no
     * conversation key is involved. The SDK generates the action's message id;
     * read it back from the entry.
     */
    public PreparedAction prepareMessageDelete(MessageDeleteParams parameters) throws Exception {
        throwIfDisposed();
        try (Memory j = FfiStrings.utf8(buildPrepareMessageDeleteJson(parameters))) {
            String resultJson = FfiStrings.consume(
                    ChatNative.INSTANCE.chat_xdk_prepare_message_delete(handle, j));
            return ChatJson.MAPPER.readValue(resultJson, PreparedAction.class);
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
    }

    /**
     * Build the signed action for marking a conversation read: the
     * {@code action_signatures} of the mark-read request
     * ({@code POST /2/chat/conversations/{id}/read}), one entry.
     *
     * <p>A read receipt is a signed plaintext event, not an encrypted message,
     * so no conversation key is involved. The SDK generates the action's
     * message id; read it back from the entry.
     */
    public PreparedAction prepareMarkConversationRead(MarkConversationReadParams parameters)
            throws Exception {
        throwIfDisposed();
        try (Memory j = FfiStrings.utf8(buildPrepareMarkConversationReadJson(parameters))) {
            String resultJson = FfiStrings.consume(
                    ChatNative.INSTANCE.chat_xdk_prepare_mark_conversation_read(handle, j));
            return ChatJson.MAPPER.readValue(resultJson, PreparedAction.class);
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
    }

    /**
     * Sign a group member removal and rotate the conversation key for the members
     * who stay ({@code publicKeys}). The result carries the new key and the action
     * signatures: the removal, a title and a description change for each one the
     * params set, re-encrypted under the new key, and the conversation-key change.
     *
     * <p>With no {@code publicKeys}, the call encrypts the new key to the stored public keys
     * ({@link #addPublicKeys}) of {@code remainingMemberIds}, and throws a
     * {@link ChatXdkException} of kind {@code INVALID_INPUT} naming each member who has no
     * stored key. With a resolver set ({@link #setResolvePublicKeys}), it first calls the
     * resolver for those members and adds the records it returns.
     *
     * <p>While the key cache is on ({@link #setCacheKeys}), the new key is cached when
     * the call returns.
     */
    public PreparedConversationChange prepareGroupMembersRemove(GroupMembersRemoveParams parameters)
            throws Exception {
        throwIfDisposed();
        String paramsJson = buildPrepareGroupMembersRemoveJson(parameters);
        resolvePublicKeysFor("group_members_remove", parameters.publicKeys, paramsJson);
        return callPrepare(paramsJson, ChatNative.INSTANCE::chat_xdk_prepare_group_members_remove);
    }

    /** Sign leaving a group. Does not rotate the conversation key. */
    public PreparedAction prepareGroupLeave(GroupLeaveParams parameters) throws Exception {
        throwIfDisposed();
        return callAction(
                buildPrepareGroupLeaveJson(parameters), ChatNative.INSTANCE::chat_xdk_prepare_group_leave);
    }

    /** Encrypt a new group title under the conversation key and sign the change. */
    public PreparedGroupMetadataChange prepareGroupTitleChange(GroupTitleChangeParams parameters)
            throws Exception {
        throwIfDisposed();
        if (parameters.conversationKey == null
                && (parameters.conversationKeyVersion == null || parameters.conversationKeyVersion.isEmpty())) {
            resolveConversationKeyFor(parameters.conversationId);
        }
        return callMetadataChange(
                buildPrepareGroupTitleChangeJson(parameters),
                ChatNative.INSTANCE::chat_xdk_prepare_group_title_change);
    }

    /**
     * Sign a group avatar change: the avatar image's media URL, as is, and the version of
     * the key the image is encrypted under. With
     * {@link GroupAvatarChangeParams#conversationKeyVersion} null or empty, the call signs
     * the version of the conversation's newest key in the opt-in key cache
     * ({@link #setCacheKeys}), the key the encrypt methods resolve.
     *
     * @throws ChatXdkException of kind {@link ChatXdkException.Kind#INVALID_STATE} if the
     *     key version is left out and no key of the conversation is cached.
     */
    public PreparedAction prepareGroupAvatarChange(GroupAvatarChangeParams parameters)
            throws Exception {
        throwIfDisposed();
        if (parameters.conversationKeyVersion == null || parameters.conversationKeyVersion.isEmpty()) {
            resolveConversationKeyFor(parameters.conversationId);
        }
        return callAction(
                buildPrepareGroupAvatarChangeJson(parameters),
                ChatNative.INSTANCE::chat_xdk_prepare_group_avatar_change);
    }

    /** Encrypt a new group description under the conversation key and sign the change. */
    public PreparedGroupMetadataChange prepareGroupDescriptionChange(
            GroupDescriptionChangeParams parameters) throws Exception {
        throwIfDisposed();
        if (parameters.conversationKey == null
                && (parameters.conversationKeyVersion == null || parameters.conversationKeyVersion.isEmpty())) {
            resolveConversationKeyFor(parameters.conversationId);
        }
        return callMetadataChange(
                buildPrepareGroupDescriptionChangeJson(parameters),
                ChatNative.INSTANCE::chat_xdk_prepare_group_description_change);
    }

    /** Sign adding group admins. */
    public PreparedAction prepareGroupAdminsAdd(GroupAdminsAddParams parameters) throws Exception {
        throwIfDisposed();
        return callAction(
                buildPrepareGroupAdminsAddJson(parameters),
                ChatNative.INSTANCE::chat_xdk_prepare_group_admins_add);
    }

    /** Sign removing group admins. */
    public PreparedAction prepareGroupAdminsRemove(GroupAdminsRemoveParams parameters) throws Exception {
        throwIfDisposed();
        return callAction(
                buildPrepareGroupAdminsRemoveJson(parameters),
                ChatNative.INSTANCE::chat_xdk_prepare_group_admins_remove);
    }

    /** Sign enabling a group invite. */
    public PreparedAction prepareGroupInviteEnable(GroupInviteEnableParams parameters) throws Exception {
        throwIfDisposed();
        return callAction(
                buildPrepareGroupInviteEnableJson(parameters),
                ChatNative.INSTANCE::chat_xdk_prepare_group_invite_enable);
    }

    /** Sign disabling a group invite. */
    public PreparedAction prepareGroupInviteDisable(GroupInviteDisableParams parameters) throws Exception {
        throwIfDisposed();
        return callAction(
                buildPrepareGroupInviteDisableJson(parameters),
                ChatNative.INSTANCE::chat_xdk_prepare_group_invite_disable);
    }

    /** Sign a request to join a group. */
    public PreparedAction prepareGroupJoinRequest(GroupJoinRequestParams parameters) throws Exception {
        throwIfDisposed();
        return callAction(
                buildPrepareGroupJoinRequestJson(parameters),
                ChatNative.INSTANCE::chat_xdk_prepare_group_join_request);
    }

    /** Sign rejecting group join requests. */
    public PreparedAction prepareGroupJoinReject(GroupJoinRejectParams parameters) throws Exception {
        throwIfDisposed();
        return callAction(
                buildPrepareGroupJoinRejectJson(parameters),
                ChatNative.INSTANCE::chat_xdk_prepare_group_join_reject);
    }

    /** Sign a message-TTL change. */
    public PreparedAction prepareMessageTtlChange(MessageTtlChangeParams parameters) throws Exception {
        throwIfDisposed();
        return callAction(
                buildPrepareMessageTtlChangeJson(parameters),
                ChatNative.INSTANCE::chat_xdk_prepare_message_ttl_change);
    }

    /** Sign clearing a conversation's message TTL. */
    public PreparedAction prepareMessageTtlRemove(MessageTtlRemoveParams parameters) throws Exception {
        throwIfDisposed();
        return callAction(
                buildPrepareMessageTtlRemoveJson(parameters),
                ChatNative.INSTANCE::chat_xdk_prepare_message_ttl_remove);
    }

    /**
     * Sign muting or unmuting a conversation, group or one-to-one, for the signer
     * alone: the {@code action_signatures} of the mute or unmute request, one entry.
     * The event is signed for the signer's own {@code {sender}:{sender}} conversation
     * and names the muted conversation in canonical colon form, the form the request
     * must name it in. The SDK generates the action's message id; read it back from
     * the entry.
     */
    public PreparedAction prepareConversationMute(ConversationMuteParams parameters)
            throws Exception {
        throwIfDisposed();
        return callAction(
                buildPrepareConversationMuteJson(parameters),
                ChatNative.INSTANCE::chat_xdk_prepare_conversation_mute);
    }

    /** Sign one screen-capture setting change. */
    public PreparedAction prepareScreenCapture(ScreenCaptureParams parameters) throws Exception {
        throwIfDisposed();
        return callAction(
                buildPrepareScreenCaptureJson(parameters),
                ChatNative.INSTANCE::chat_xdk_prepare_screen_capture);
    }

    /**
     * Sign archiving or unarchiving a conversation, group or one-to-one: the
     * {@code action_signatures} of the archive request
     * ({@code POST /2/chat/conversations/{id}/archive}) or the unarchive request
     * ({@code DELETE} on the same path), one entry. The SDK generates the action's
     * message id; read it back from the entry.
     */
    public PreparedAction prepareConversationArchive(ConversationArchiveParams parameters)
            throws Exception {
        throwIfDisposed();
        return callAction(
                buildPrepareConversationArchiveJson(parameters),
                ChatNative.INSTANCE::chat_xdk_prepare_conversation_archive);
    }

    private PreparedConversationChange callPrepare(String paramsJson, ParamsJsonFn fn) throws Exception {
        try (Memory j = FfiStrings.utf8(paramsJson)) {
            String resultJson = FfiStrings.consume(fn.apply(handle, j));
            return ChatJson.MAPPER.readValue(resultJson, PreparedConversationChange.class);
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
    }

    private PreparedGroupMetadataChange callMetadataChange(String paramsJson, ParamsJsonFn fn)
            throws Exception {
        try (Memory j = FfiStrings.utf8(paramsJson)) {
            String resultJson = FfiStrings.consume(fn.apply(handle, j));
            return ChatJson.MAPPER.readValue(resultJson, PreparedGroupMetadataChange.class);
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
    }

    private PreparedAction callAction(String paramsJson, ParamsJsonFn fn) throws Exception {
        try (Memory j = FfiStrings.utf8(paramsJson)) {
            String resultJson = FfiStrings.consume(fn.apply(handle, j));
            return ChatJson.MAPPER.readValue(resultJson, PreparedAction.class);
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
    }

    /**
     * Decrypt a group title or description the X API returns for a conversation
     * (base64 ciphertext) with the raw 32-byte conversation key. Group changes in
     * events need no call of their own: {@link #decryptEvent} returns them decrypted.
     */
    public String decrypt(String ciphertextB64, byte[] conversationKey) {
        throwIfDisposed();
        Objects.requireNonNull(conversationKey, "conversationKey");
        try (Memory ct = FfiStrings.utf8(ciphertextB64);
                Memory ck = FfiStrings.utf8(Base64.getEncoder().encodeToString(conversationKey))) {
            return FfiStrings.consume(ChatNative.INSTANCE.chat_xdk_decrypt(handle, ct, ck));
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
    }

    /**
     * Encrypt a message for the X API.
     * POST the returned {@link SendPayload} fields to
     * {@code POST /2/chat/conversations/{id}/messages}. A v1 message with files takes an id
     * derived from its files, so building it again gives the same id; other messages take a random
     * id. Encrypt each file afterwards with {@link #encryptFile} or {@link #fileEncryptor} and the
     * payload's {@link SendPayload#eventB64}.
     */
    public SendPayload encryptMessage(EncryptMessageParams parameters) throws Exception {
        throwIfDisposed();
        if (parameters.conversationKey == null
                && (parameters.conversationKeyVersion == null || parameters.conversationKeyVersion.isEmpty())) {
            resolveConversationKeyFor(parameters.conversationId);
        }
        return callEncrypt(buildEncryptMessageJson(parameters), ChatNative.INSTANCE::chat_xdk_encrypt_message);
    }

    /**
     * Encrypt a forward of an existing message for the X API: a new message carrying the
     * original's full text and entities, an optional comment, and the original's attachments
     * uploaded again to this conversation. Its id and files work as for {@link #encryptMessage}.
     */
    public SendPayload encryptForward(EncryptForwardParams parameters) throws Exception {
        throwIfDisposed();
        if (parameters.conversationKey == null
                && (parameters.conversationKeyVersion == null || parameters.conversationKeyVersion.isEmpty())) {
            resolveConversationKeyFor(parameters.conversationId);
        }
        return callEncrypt(buildEncryptForwardJson(parameters), ChatNative.INSTANCE::chat_xdk_encrypt_forward);
    }

    /**
     * Encrypt a reply message for the X API.
     * Like {@link #encryptMessage} but includes a reply-to preview; the reply's id and files work
     * the same way.
     */
    public SendPayload encryptReply(EncryptReplyParams parameters) throws Exception {
        throwIfDisposed();
        if (parameters.conversationKey == null
                && (parameters.conversationKeyVersion == null || parameters.conversationKeyVersion.isEmpty())) {
            resolveConversationKeyFor(parameters.conversationId);
        }
        return callEncrypt(buildEncryptReplyJson(parameters), ChatNative.INSTANCE::chat_xdk_encrypt_reply);
    }

    /** Encrypt a reaction-add for the X API. */
    public SendPayload encryptAddReaction(EncryptReactionParams parameters) throws Exception {
        throwIfDisposed();
        if (parameters.conversationKey == null
                && (parameters.conversationKeyVersion == null || parameters.conversationKeyVersion.isEmpty())) {
            if (parameters.conversationId != null && !parameters.conversationId.isEmpty()) {
                resolveConversationKeyFor(parameters.conversationId);
            } else if (parameters.targetEvent != null && !parameters.targetEvent.isEmpty()) {
                resolveConversationKeyForEvent(parameters.targetEvent);
            }
        }
        return callEncrypt(buildReactionJson(parameters), ChatNative.INSTANCE::chat_xdk_encrypt_add_reaction);
    }

    /** Encrypt a reaction-remove for the X API. */
    public SendPayload encryptRemoveReaction(EncryptReactionParams parameters) throws Exception {
        throwIfDisposed();
        if (parameters.conversationKey == null
                && (parameters.conversationKeyVersion == null || parameters.conversationKeyVersion.isEmpty())) {
            if (parameters.conversationId != null && !parameters.conversationId.isEmpty()) {
                resolveConversationKeyFor(parameters.conversationId);
            } else if (parameters.targetEvent != null && !parameters.targetEvent.isEmpty()) {
                resolveConversationKeyForEvent(parameters.targetEvent);
            }
        }
        return callEncrypt(buildReactionJson(parameters), ChatNative.INSTANCE::chat_xdk_encrypt_remove_reaction);
    }

    /** Encrypt a message edit for the X API. */
    public SendPayload encryptEdit(EncryptEditParams parameters) throws Exception {
        throwIfDisposed();
        if (parameters.conversationKey == null
                && (parameters.conversationKeyVersion == null || parameters.conversationKeyVersion.isEmpty())) {
            if (parameters.conversationId != null && !parameters.conversationId.isEmpty()) {
                resolveConversationKeyFor(parameters.conversationId);
            } else if (parameters.targetEvent != null && !parameters.targetEvent.isEmpty()) {
                resolveConversationKeyForEvent(parameters.targetEvent);
            }
        }
        return callEncrypt(buildEncryptEditJson(parameters), ChatNative.INSTANCE::chat_xdk_encrypt_edit);
    }

    @FunctionalInterface
    private interface ParamsJsonFn {
        FfiResult.ByValue apply(Pointer h, Pointer json);
    }

    private SendPayload callEncrypt(String paramsJson, ParamsJsonFn fn) throws Exception {
        try (Memory j = FfiStrings.utf8(paramsJson)) {
            String resultJson = FfiStrings.consume(fn.apply(handle, j));
            return ChatJson.MAPPER.readValue(resultJson, SendPayload.class);
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
    }

    /**
     * Decrypt an ECIES-encrypted conversation key from a {@code KeyChange} event.
     * Call this once per key version and cache the result; pass it to
     * {@link #decryptEvent} for all subsequent messages.
     *
     * @param encryptedKeyB64 Base64-encoded encrypted key from the {@code KeyChange} event
     *     ({@code conversation_participant_keys[].encrypted_conversation_key}).
     * @return Raw 32-byte decrypted conversation key.
     */
    public byte[] decryptConversationKey(String encryptedKeyB64) {
        throwIfDisposed();
        try (Memory enc = FfiStrings.utf8(encryptedKeyB64)) {
            String b64 = FfiStrings.consume(ChatNative.INSTANCE.chat_xdk_decrypt_conversation_key(handle, enc));
            return Base64.getDecoder().decode(b64);
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
    }

    /** Encode a version &#8594; key map as {@code {"version": "base64", ...}}. */
    private static ObjectNode conversationKeysJson(Map<String, byte[]> conversationKeys) {
        ObjectNode json = ChatJson.MAPPER.createObjectNode();
        if (conversationKeys != null) {
            for (Map.Entry<String, byte[]> e : conversationKeys.entrySet()) {
                json.put(e.getKey(), Base64.getEncoder().encodeToString(e.getValue()));
            }
        }
        return json;
    }

    /** Add an optional conversation key (base64) and its version to file params. */
    private static void putConversationKey(ObjectNode n, byte[] conversationKey, String conversationKeyVersion) {
        if (conversationKey != null) {
            n.put("conversation_key", Base64.getEncoder().encodeToString(conversationKey));
        }
        if (conversationKeyVersion != null) {
            n.put("conversation_key_version", conversationKeyVersion);
        }
    }

    private static String fileParamsJson(
            String eventB64, Map<String, byte[]> conversationKeys, String mediaHashKey) {
        ObjectNode n = ChatJson.MAPPER.createObjectNode();
        n.put("event_b64", eventB64);
        n.set("conversation_keys", conversationKeysJson(conversationKeys));
        n.put("media_hash_key", mediaHashKey);
        return n.toString();
    }

    // JsonNode.toString() writes the tree as JSON without a checked exception.
    private byte[] callFile(ObjectNode params, ParamsJsonFn fn) {
        try (Memory j = FfiStrings.utf8(params.toString())) {
            return Base64.getDecoder().decode(FfiStrings.consume(fn.apply(handle, j)));
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
    }

    /**
     * Encrypt a file of an outgoing message, after the message is built. The SDK finds the
     * attachment that names {@link EncryptFileParams#mediaHashKey} in the message
     * {@link EncryptFileParams#eventB64} carries, and encrypts the file under that attachment's
     * key. Upload the result under the same media hash key; its size is
     * {@link ChatXdkUtilities#encryptedFileSize}.
     *
     * @return Encrypted bytes.
     * @throws ChatXdkException if the event is not a message with this file, or the conversation
     *     key is not the one the message was encrypted under. The message says what to pass instead.
     */
    public byte[] encryptFile(EncryptFileParams parameters) {
        throwIfDisposed();
        Objects.requireNonNull(parameters, "parameters");
        if (parameters.conversationKey == null
                && (parameters.conversationKeyVersion == null || parameters.conversationKeyVersion.isEmpty())) {
            resolveConversationKeyForEventUnchecked(parameters.eventB64);
        }
        ObjectNode n = ChatJson.MAPPER.createObjectNode();
        n.put("file", Base64.getEncoder().encodeToString(parameters.file == null ? new byte[0] : parameters.file));
        n.put("event_b64", parameters.eventB64);
        n.put("media_hash_key", parameters.mediaHashKey);
        putConversationKey(n, parameters.conversationKey, parameters.conversationKeyVersion);
        return callFile(n, ChatNative.INSTANCE::chat_xdk_encrypt_file);
    }

    /**
     * Decrypt an encrypted file (e.g. an image or video), as downloaded. With
     * {@link DecryptFileParams#conversationKeys} null or empty, the conversation's keys come
     * from the opt-in key cache ({@link #setCacheKeys}).
     *
     * @return Decrypted bytes.
     * @throws ChatXdkException if the key version is missing, the event is not an encrypted
     *     message with this file, or {@link DecryptFileParams#encrypted} is not the file's
     *     complete encrypted bytes. The message says what to pass instead.
     */
    public byte[] decryptFile(DecryptFileParams parameters) {
        throwIfDisposed();
        Objects.requireNonNull(parameters, "parameters");
        ObjectNode n = ChatJson.MAPPER.createObjectNode();
        n.put("encrypted", Base64.getEncoder().encodeToString(
                parameters.encrypted == null ? new byte[0] : parameters.encrypted));
        n.put("event_b64", parameters.eventB64);
        n.set("conversation_keys", conversationKeysJson(parameters.conversationKeys));
        n.put("media_hash_key", parameters.mediaHashKey);
        return callFile(n, ChatNative.INSTANCE::chat_xdk_decrypt_file);
    }

    /**
     * Create an incremental encryptor for a file too large to hold in memory. Takes the params of
     * {@link #encryptFile} apart from the file, which is fed to the encryptor.
     *
     * @return A new {@link FileEncryptor}; close it when finished.
     * @throws ChatXdkException if the event is not a message with this file, or the conversation
     *     key is not the one the message was encrypted under. The message says what to pass instead.
     */
    public FileEncryptor fileEncryptor(FileEncryptorParams parameters) {
        throwIfDisposed();
        Objects.requireNonNull(parameters, "parameters");
        if (parameters.conversationKey == null
                && (parameters.conversationKeyVersion == null || parameters.conversationKeyVersion.isEmpty())) {
            resolveConversationKeyForEventUnchecked(parameters.eventB64);
        }
        try {
            ObjectNode n = ChatJson.MAPPER.createObjectNode();
            n.put("event_b64", parameters.eventB64);
            n.put("media_hash_key", parameters.mediaHashKey);
            putConversationKey(n, parameters.conversationKey, parameters.conversationKeyVersion);
            return FileEncryptor.create(handle, n.toString());
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
    }

    /**
     * Create an incremental decryptor for an encrypted file too large to hold in memory. Takes the
     * params of {@link #decryptFile} apart from the encrypted bytes, which are fed to the decryptor.
     *
     * @return A new {@link FileDecryptor}; close it when finished.
     * @throws ChatXdkException if the key version is missing, or the event is not an encrypted
     *     message with this file. The message says what to pass instead.
     */
    public FileDecryptor fileDecryptor(FileDecryptorParams parameters) {
        throwIfDisposed();
        Objects.requireNonNull(parameters, "parameters");
        try {
            return FileDecryptor.create(
                    handle, fileParamsJson(parameters.eventB64, parameters.conversationKeys, parameters.mediaHashKey));
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
    }

    /**
     * Encrypt a file under a key you already hold, rather than from a message: a group's avatar
     * image under the conversation key whose version is signed next to the avatar URL, or an app's
     * own files at rest. The file is encrypted under the key itself, in the format {@link
     * #encryptFile} writes; its size is {@link ChatXdkUtilities#encryptedFileSize}.
     *
     * @return Encrypted bytes.
     * @throws ChatXdkException of kind {@link ChatXdkException.Kind#INVALID_INPUT} if the key is
     *     not 32 bytes.
     */
    public byte[] encryptFileWithKey(EncryptFileWithKeyParams parameters) {
        throwIfDisposed();
        Objects.requireNonNull(parameters, "parameters");
        ObjectNode n = ChatJson.MAPPER.createObjectNode();
        n.put("file", Base64.getEncoder().encodeToString(parameters.file == null ? new byte[0] : parameters.file));
        if (parameters.key != null) {
            n.put("key", Base64.getEncoder().encodeToString(parameters.key));
        }
        return callFile(n, ChatNative.INSTANCE::chat_xdk_encrypt_file_with_key);
    }

    /**
     * Decrypt a file encrypted under a key you already hold, as downloaded, such as a group's
     * avatar image under the conversation key for the version its avatar change names.
     *
     * @return Decrypted bytes.
     * @throws ChatXdkException of kind {@link ChatXdkException.Kind#INVALID_INPUT} if the key is
     *     not 32 bytes, or of kind {@link ChatXdkException.Kind#DECRYPTION} if {@link
     *     DecryptFileWithKeyParams#encrypted} is not the complete file encrypted under the key.
     */
    public byte[] decryptFileWithKey(DecryptFileWithKeyParams parameters) {
        throwIfDisposed();
        Objects.requireNonNull(parameters, "parameters");
        ObjectNode n = ChatJson.MAPPER.createObjectNode();
        n.put("encrypted", Base64.getEncoder().encodeToString(
                parameters.encrypted == null ? new byte[0] : parameters.encrypted));
        if (parameters.key != null) {
            n.put("key", Base64.getEncoder().encodeToString(parameters.key));
        }
        return callFile(n, ChatNative.INSTANCE::chat_xdk_decrypt_file_with_key);
    }

    /**
     * Sign application data with the signing key. Throws {@link ChatXdkException} for an
     * event signature payload or a public key, which only the SDK signs.
     *
     * @param data Bytes to sign. May be empty but not null.
     * @return 64-byte ECDSA P-256 signature.
     */
    public byte[] sign(byte[] data) {
        throwIfDisposed();
        Objects.requireNonNull(data, "data");
        FfiResult.ByValue r;
        try {
            if (data.length == 0) {
                r = ChatNative.INSTANCE.chat_xdk_sign(handle, null, 0);
            } else {
                try (Memory m = new Memory(data.length)) {
                    m.write(0, data, 0, data.length);
                    r = ChatNative.INSTANCE.chat_xdk_sign(handle, m, data.length);
                }
            }
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
        String sigB64 = FfiStrings.consume(r);
        return Base64.getDecoder().decode(sigB64);
    }

    /**
     * Verify an ECDSA signature.
     *
     * @param publicKeyB64 Base64-encoded signing public key (SEC1 or SPKI).
     * @param signature Raw signature bytes from {@link #sign}.
     * @param data The original signed data.
     * @return {@code true} if the signature is valid, {@code false} if invalid.
     * @throws ChatXdkException of kind {@link ChatXdkException.Kind#INVALID_INPUT} for a malformed
     *     public key or signature, never returned as a {@code false} result. Verifying needs no
     *     loaded keys.
     */
    public boolean verify(String publicKeyB64, byte[] signature, byte[] data) {
        throwIfDisposed();
        Objects.requireNonNull(signature, "signature");
        Objects.requireNonNull(data, "data");
        String sigB64 = Base64.getEncoder().encodeToString(signature);
        try (Memory pk = FfiStrings.utf8(publicKeyB64);
                Memory sig = FfiStrings.utf8(sigB64)) {
            if (data.length == 0) {
                return FfiStrings.consumeBool(ChatNative.INSTANCE.chat_xdk_verify(handle, pk, sig, null, 0));
            }
            try (Memory dm = new Memory(data.length)) {
                dm.write(0, data, 0, data.length);
                return FfiStrings.consumeBool(ChatNative.INSTANCE.chat_xdk_verify(handle, pk, sig, dm, data.length));
            }
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
    }

    /**
     * Verify that a signing key is authentically bound to an identity key.
     * Call this when you receive another user's public keys from the X API
     * to detect server-side key substitution. All arguments are base64.
     */
    public boolean verifyKeyBinding(String identityPublicKeyB64, String signingPublicKeyB64, String identityPublicKeySignatureB64) {
        throwIfDisposed();
        try (Memory identity = FfiStrings.utf8(identityPublicKeyB64);
                Memory signing = FfiStrings.utf8(signingPublicKeyB64);
                Memory sig = FfiStrings.utf8(identityPublicKeySignatureB64)) {
            return FfiStrings.consumeBool(
                    ChatNative.INSTANCE.chat_xdk_verify_key_binding(handle, identity, signing, sig));
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
    }

    /**
     * Report whether the loaded identity public key is the key in
     * {@code publicKeyB64}. The X API returns the identity public key in
     * SPKI/DER encoding while getPublicKeys returns the raw SEC1 point;
     * this accepts either encoding, so use it to check whether the keys on
     * this device belong to a key registered to the account.
     */
    public boolean matchesRegisteredKey(String publicKeyB64) {
        throwIfDisposed();
        try (Memory publicKey = FfiStrings.utf8(publicKeyB64)) {
            return FfiStrings.consumeBool(ChatNative.INSTANCE.chat_xdk_matches_registered_key(handle, publicKey));
        } finally {
            NativeCleaner.reachabilityFence(this);
        }
    }

    private static ConversationKeyBundle parseConversationKeyBundle(JsonNode root) throws Exception {
        ConversationKeyBundle b = new ConversationKeyBundle();
        if (root == null || root.isNull()) {
            b.keys = Collections.emptyMap();
            return b;
        }
        b.keys = parseKeyMap(root.get("keys"));
        Map<String, Map<String, byte[]>> keysByConversation = new LinkedHashMap<>();
        JsonNode keysByConversationEl = root.get("keys_by_conversation");
        if (keysByConversationEl != null && keysByConversationEl.isObject()) {
            keysByConversationEl
                    .fields()
                    .forEachRemaining(e -> keysByConversation.put(e.getKey(), parseKeyMap(e.getValue())));
        }
        b.keysByConversation = keysByConversation;
        if (root.hasNonNull("latest_version")) {
            b.latestVersion = root.get("latest_version").asText();
        }
        Map<String, String> latestVersions = new LinkedHashMap<>();
        JsonNode latestVersionsEl = root.get("latest_versions");
        if (latestVersionsEl != null && latestVersionsEl.isObject()) {
            latestVersionsEl.fields().forEachRemaining(e -> latestVersions.put(e.getKey(), e.getValue().asText()));
        }
        b.latestVersions = latestVersions;
        return b;
    }

    /** Parse a key map, {@code {"version": "base64", ...}}. */
    private static Map<String, byte[]> parseKeyMap(JsonNode keysEl) {
        Map<String, byte[]> keys = new LinkedHashMap<>();
        if (keysEl != null && keysEl.isObject()) {
            keysEl.fields()
                    .forEachRemaining(
                            e -> keys.put(e.getKey(), Base64.getDecoder().decode(e.getValue().asText())));
        }
        return keys;
    }

    /** Parse an object keyed by index, as a string, into its entries. */
    private static <T> Map<String, T> parseIndexed(JsonNode node, Class<T> type) throws Exception {
        Map<String, T> entries = new LinkedHashMap<>();
        if (node != null && node.isObject()) {
            Iterator<Map.Entry<String, JsonNode>> fields = node.fields();
            while (fields.hasNext()) {
                Map.Entry<String, JsonNode> field = fields.next();
                entries.put(field.getKey(), ChatJson.MAPPER.treeToValue(field.getValue(), type));
            }
        }
        return entries;
    }

    private static Object[][] serializeEntities(List<EntityDescriptor> entities) {
        Object[][] result = new Object[entities.size()][];
        for (int i = 0; i < entities.size(); i++) {
            EntityDescriptor e = entities.get(i);
            result[i] = new Object[] {e.start, e.end, e.entityType};
        }
        return result;
    }

    // An absent optional slot stays out of the document entirely, which the
    // FFI reads as unset — the value then resolves from the session identity /
    // key cache.
    private static void putIdentityAndKey(
            ObjectNode n,
            String senderId,
            String signingKeyVersion,
            byte[] conversationKey,
            String conversationKeyVersion) {
        if (senderId != null) {
            n.put("sender_id", senderId);
        }
        if (signingKeyVersion != null) {
            n.put("signing_key_version", signingKeyVersion);
        }
        if (conversationKey != null) {
            n.put("conversation_key", Base64.getEncoder().encodeToString(conversationKey));
        }
        if (conversationKeyVersion != null) {
            n.put("conversation_key_version", conversationKeyVersion);
        }
    }

    private static String buildEncryptForwardJson(EncryptForwardParams p) throws Exception {
        ObjectNode n = ChatJson.MAPPER.createObjectNode();
        n.put("conversation_id", p.conversationId);
        n.put("forwarded_text", p.forwardedText);
        if (p.forwardedEntities != null) {
            n.set("forwarded_entities", ChatJson.MAPPER.valueToTree(serializeEntities(p.forwardedEntities)));
        }
        if (p.text != null) {
            n.put("text", p.text);
        }
        if (p.entities != null) {
            n.set("entities", ChatJson.MAPPER.valueToTree(serializeEntities(p.entities)));
        }
        if (p.attachments != null) {
            n.set("attachments", ChatJson.MAPPER.valueToTree(p.attachments));
        }
        putIdentityAndKey(n, p.senderId, p.signingKeyVersion, p.conversationKey, p.conversationKeyVersion);
        if (p.shouldNotify != null) {
            n.put("should_notify", p.shouldNotify);
        }
        if (p.ttlMsec != null) {
            n.put("ttl_msec", p.ttlMsec);
        }
        return ChatJson.MAPPER.writeValueAsString(n);
    }

    private static String buildEncryptMessageJson(EncryptMessageParams p) throws Exception {
        ObjectNode n = ChatJson.MAPPER.createObjectNode();
        n.put("conversation_id", p.conversationId);
        n.put("text", p.text);
        putIdentityAndKey(n, p.senderId, p.signingKeyVersion, p.conversationKey, p.conversationKeyVersion);
        if (p.entities != null) {
            n.set("entities", ChatJson.MAPPER.valueToTree(serializeEntities(p.entities)));
        }
        if (p.attachments != null) {
            n.set("attachments", ChatJson.MAPPER.valueToTree(p.attachments));
        }
        if (p.quickReply != null) {
            n.set("quick_reply", ChatJson.MAPPER.valueToTree(p.quickReply));
        }
        if (p.shouldNotify != null) {
            n.put("should_notify", p.shouldNotify);
        }
        if (p.ttlMsec != null) {
            n.put("ttl_msec", p.ttlMsec);
        }
        return ChatJson.MAPPER.writeValueAsString(n);
    }

    private static String buildEncryptReplyJson(EncryptReplyParams p) throws Exception {
        ObjectNode n = ChatJson.MAPPER.createObjectNode();
        n.put("conversation_id", p.conversationId);
        n.put("text", p.text);
        if (p.replyToEvent != null) {
            n.put("reply_to_event", p.replyToEvent);
        }
        if (p.replyToEditEvent != null) {
            n.put("reply_to_edit_event", p.replyToEditEvent);
        }
        if (p.replyToCkces != null) {
            n.set("reply_to_ckces", ChatJson.MAPPER.valueToTree(p.replyToCkces));
        }
        putIdentityAndKey(n, p.senderId, p.signingKeyVersion, p.conversationKey, p.conversationKeyVersion);
        if (p.replyToSequenceId != null) {
            n.put("reply_to_sequence_id", p.replyToSequenceId);
        }
        if (p.replyToMessageId != null) {
            n.put("reply_to_message_id", p.replyToMessageId);
        }
        if (p.replyToSenderId != null) {
            n.put("reply_to_sender_id", p.replyToSenderId);
        }
        if (p.replyToText != null) {
            n.put("reply_to_text", p.replyToText);
        }
        if (p.entities != null) {
            n.set("entities", ChatJson.MAPPER.valueToTree(serializeEntities(p.entities)));
        }
        if (p.attachments != null) {
            n.set("attachments", ChatJson.MAPPER.valueToTree(p.attachments));
        }
        if (p.replyToEntities != null) {
            n.set("reply_to_entities", ChatJson.MAPPER.valueToTree(serializeEntities(p.replyToEntities)));
        }
        if (p.replyToAttachments != null) {
            n.set("reply_to_attachments", ChatJson.MAPPER.valueToTree(p.replyToAttachments));
        }
        if (p.replyToAttachmentId != null) {
            n.put("reply_to_attachment_id", p.replyToAttachmentId);
        }
        if (p.quickReply != null) {
            n.set("quick_reply", ChatJson.MAPPER.valueToTree(p.quickReply));
        }
        if (p.shouldNotify != null) {
            n.put("should_notify", p.shouldNotify);
        }
        if (p.ttlMsec != null) {
            n.put("ttl_msec", p.ttlMsec);
        }
        return ChatJson.MAPPER.writeValueAsString(n);
    }

    private static String buildReactionJson(EncryptReactionParams p) throws Exception {
        ObjectNode n = ChatJson.MAPPER.createObjectNode();
        n.put("emoji", p.emoji);
        if (p.targetEvent != null) {
            n.put("target_event", p.targetEvent);
        }
        if (p.conversationId != null) {
            n.put("conversation_id", p.conversationId);
        }
        if (p.targetMessageSequenceId != null) {
            n.put("target_message_sequence_id", p.targetMessageSequenceId);
        }
        if (p.targetAttachmentId != null) {
            n.put("target_attachment_id", p.targetAttachmentId);
        }
        putIdentityAndKey(n, p.senderId, p.signingKeyVersion, p.conversationKey, p.conversationKeyVersion);
        return ChatJson.MAPPER.writeValueAsString(n);
    }

    private static String buildEncryptEditJson(EncryptEditParams p) throws Exception {
        ObjectNode n = ChatJson.MAPPER.createObjectNode();
        n.put("updated_text", p.updatedText);
        if (p.targetEvent != null) {
            n.put("target_event", p.targetEvent);
        }
        if (p.entities != null) {
            n.set("entities", ChatJson.MAPPER.valueToTree(serializeEntities(p.entities)));
        }
        if (p.conversationId != null) {
            n.put("conversation_id", p.conversationId);
        }
        if (p.targetMessageSequenceId != null) {
            n.put("target_message_sequence_id", p.targetMessageSequenceId);
        }
        if (p.targetMessageId != null) {
            n.put("target_message_id", p.targetMessageId);
        }
        putIdentityAndKey(n, p.senderId, p.signingKeyVersion, p.conversationKey, p.conversationKeyVersion);
        return ChatJson.MAPPER.writeValueAsString(n);
    }

    private static String buildPrepareMessageDeleteJson(MessageDeleteParams p) throws Exception {
        ObjectNode n = ChatJson.MAPPER.createObjectNode();
        n.put("conversation_id", p.conversationId);
        n.set("sequence_ids", ChatJson.MAPPER.valueToTree(
                p.sequenceIds == null ? Collections.emptyList() : p.sequenceIds));
        n.put("delete_for_all", p.deleteForAll);
        putIdentityAndKey(n, p.senderId, p.signingKeyVersion, null, null);
        return ChatJson.MAPPER.writeValueAsString(n);
    }

    private static void putIds(ObjectNode n, String field, List<String> ids) {
        n.set(field, ChatJson.MAPPER.valueToTree(ids == null ? Collections.emptyList() : ids));
    }

    /**
     * Write a prepare call's {@code public_keys}: the keys the params pass, or an empty list
     * when they pass none, which has the call read the stored public keys.
     */
    private static void putPublicKeys(ObjectNode n, List<PublicKeyInput> publicKeys) {
        n.set("public_keys", ChatJson.MAPPER.valueToTree(publicKeys == null ? Collections.emptyList() : publicKeys));
    }

    /** Write a list of user ids the stored public keys are read for, left out when there are none. */
    private static void putOptionalIds(ObjectNode n, String field, List<String> ids) {
        if (ids != null && !ids.isEmpty()) {
            n.set(field, ChatJson.MAPPER.valueToTree(ids));
        }
    }

    /** Parse a JSON array of user ids. */
    private static List<String> parseUserIds(String json) throws Exception {
        List<String> userIds = new ArrayList<>();
        if (json.isEmpty()) {
            return userIds;
        }
        JsonNode root = ChatJson.MAPPER.readTree(json);
        if (root != null && root.isArray()) {
            for (JsonNode el : root) {
                userIds.add(el.asText());
            }
        }
        return userIds;
    }

    private static String buildPrepareGroupMembersRemoveJson(GroupMembersRemoveParams p) throws Exception {
        ObjectNode n = ChatJson.MAPPER.createObjectNode();
        putPublicKeys(n, p.publicKeys);
        n.put("conversation_id", p.conversationId);
        putIds(n, "user_ids", p.userIds);
        putOptionalIds(n, "remaining_member_ids", p.remainingMemberIds);
        if (p.title != null) {
            n.put("title", p.title);
        }
        if (p.description != null) {
            n.put("description", p.description);
        }
        putIdentityAndKey(n, p.senderId, p.signingKeyVersion, null, null);
        return ChatJson.MAPPER.writeValueAsString(n);
    }

    private static String buildPrepareGroupLeaveJson(GroupLeaveParams p) throws Exception {
        ObjectNode n = ChatJson.MAPPER.createObjectNode();
        n.put("conversation_id", p.conversationId);
        if (p.promoteAdminId != null) {
            n.put("promote_admin_id", p.promoteAdminId);
        }
        if (p.conversationKeyVersion != null) {
            n.put("conversation_key_version", p.conversationKeyVersion);
        }
        putIdentityAndKey(n, p.senderId, p.signingKeyVersion, null, null);
        return ChatJson.MAPPER.writeValueAsString(n);
    }

    private static String buildPrepareGroupTitleChangeJson(GroupTitleChangeParams p) throws Exception {
        ObjectNode n = ChatJson.MAPPER.createObjectNode();
        n.put("conversation_id", p.conversationId);
        n.put("new_title", p.newTitle);
        putIdentityAndKey(n, p.senderId, p.signingKeyVersion, p.conversationKey, p.conversationKeyVersion);
        return ChatJson.MAPPER.writeValueAsString(n);
    }

    private static String buildPrepareGroupAvatarChangeJson(GroupAvatarChangeParams p) throws Exception {
        ObjectNode n = ChatJson.MAPPER.createObjectNode();
        n.put("conversation_id", p.conversationId);
        n.put("new_avatar_url", p.newAvatarUrl);
        // A version left out is omitted, so the core signs the newest cached key's.
        if (p.conversationKeyVersion != null && !p.conversationKeyVersion.isEmpty()) {
            n.put("conversation_key_version", p.conversationKeyVersion);
        }
        putIdentityAndKey(n, p.senderId, p.signingKeyVersion, null, null);
        return ChatJson.MAPPER.writeValueAsString(n);
    }

    private static String buildPrepareGroupDescriptionChangeJson(GroupDescriptionChangeParams p)
            throws Exception {
        ObjectNode n = ChatJson.MAPPER.createObjectNode();
        n.put("conversation_id", p.conversationId);
        n.put("new_description", p.newDescription);
        putIdentityAndKey(n, p.senderId, p.signingKeyVersion, p.conversationKey, p.conversationKeyVersion);
        return ChatJson.MAPPER.writeValueAsString(n);
    }

    private static String buildPrepareGroupAdminsAddJson(GroupAdminsAddParams p) throws Exception {
        ObjectNode n = ChatJson.MAPPER.createObjectNode();
        n.put("conversation_id", p.conversationId);
        putIds(n, "user_ids", p.userIds);
        putIdentityAndKey(n, p.senderId, p.signingKeyVersion, null, null);
        return ChatJson.MAPPER.writeValueAsString(n);
    }

    private static String buildPrepareGroupAdminsRemoveJson(GroupAdminsRemoveParams p) throws Exception {
        ObjectNode n = ChatJson.MAPPER.createObjectNode();
        n.put("conversation_id", p.conversationId);
        putIds(n, "user_ids", p.userIds);
        putIdentityAndKey(n, p.senderId, p.signingKeyVersion, null, null);
        return ChatJson.MAPPER.writeValueAsString(n);
    }

    private static String buildPrepareGroupInviteEnableJson(GroupInviteEnableParams p) throws Exception {
        ObjectNode n = ChatJson.MAPPER.createObjectNode();
        n.put("conversation_id", p.conversationId);
        n.put("invite_url", p.inviteUrl);
        if (p.expiresAtMsec != null) {
            n.put("expires_at_msec", p.expiresAtMsec);
        }
        if (p.affiliateId != null) {
            n.put("affiliate_id", p.affiliateId);
        }
        putIdentityAndKey(n, p.senderId, p.signingKeyVersion, null, null);
        return ChatJson.MAPPER.writeValueAsString(n);
    }

    private static String buildPrepareGroupInviteDisableJson(GroupInviteDisableParams p) throws Exception {
        ObjectNode n = ChatJson.MAPPER.createObjectNode();
        n.put("conversation_id", p.conversationId);
        if (p.disabledBy != null) {
            n.put("disabled_by", p.disabledBy);
        }
        putIdentityAndKey(n, p.senderId, p.signingKeyVersion, null, null);
        return ChatJson.MAPPER.writeValueAsString(n);
    }

    private static String buildPrepareGroupJoinRequestJson(GroupJoinRequestParams p) throws Exception {
        ObjectNode n = ChatJson.MAPPER.createObjectNode();
        n.put("conversation_id", p.conversationId);
        if (p.requestingUserId != null) {
            n.put("requesting_user_id", p.requestingUserId);
        }
        putIdentityAndKey(n, p.senderId, p.signingKeyVersion, null, null);
        return ChatJson.MAPPER.writeValueAsString(n);
    }

    private static String buildPrepareGroupJoinRejectJson(GroupJoinRejectParams p) throws Exception {
        ObjectNode n = ChatJson.MAPPER.createObjectNode();
        n.put("conversation_id", p.conversationId);
        putIds(n, "user_ids", p.userIds);
        putIdentityAndKey(n, p.senderId, p.signingKeyVersion, null, null);
        return ChatJson.MAPPER.writeValueAsString(n);
    }

    private static String buildPrepareMessageTtlChangeJson(MessageTtlChangeParams p) throws Exception {
        ObjectNode n = ChatJson.MAPPER.createObjectNode();
        n.put("conversation_id", p.conversationId);
        n.put("ttl_msec", p.ttlMsec);
        putIdentityAndKey(n, p.senderId, p.signingKeyVersion, null, null);
        return ChatJson.MAPPER.writeValueAsString(n);
    }

    private static String buildPrepareMessageTtlRemoveJson(MessageTtlRemoveParams p) throws Exception {
        ObjectNode n = ChatJson.MAPPER.createObjectNode();
        n.put("conversation_id", p.conversationId);
        putIdentityAndKey(n, p.senderId, p.signingKeyVersion, null, null);
        return ChatJson.MAPPER.writeValueAsString(n);
    }

    private static String buildPrepareConversationMuteJson(ConversationMuteParams p)
            throws Exception {
        ObjectNode n = ChatJson.MAPPER.createObjectNode();
        n.put("conversation_id", p.conversationId);
        n.put("muted", p.muted);
        putIdentityAndKey(n, p.senderId, p.signingKeyVersion, null, null);
        return ChatJson.MAPPER.writeValueAsString(n);
    }

    private static String buildPrepareScreenCaptureJson(ScreenCaptureParams p) throws Exception {
        ObjectNode n = ChatJson.MAPPER.createObjectNode();
        n.put("conversation_id", p.conversationId);
        n.put("change", p.change.name());
        putIdentityAndKey(n, p.senderId, p.signingKeyVersion, null, null);
        return ChatJson.MAPPER.writeValueAsString(n);
    }

    private static String buildPrepareConversationArchiveJson(ConversationArchiveParams p)
            throws Exception {
        ObjectNode n = ChatJson.MAPPER.createObjectNode();
        n.put("conversation_id", p.conversationId);
        n.put("archived", p.archived);
        putIdentityAndKey(n, p.senderId, p.signingKeyVersion, null, null);
        return ChatJson.MAPPER.writeValueAsString(n);
    }

    private static String buildPrepareMarkConversationReadJson(MarkConversationReadParams p)
            throws Exception {
        ObjectNode n = ChatJson.MAPPER.createObjectNode();
        n.put("conversation_id", p.conversationId);
        n.put("seen_until_sequence_id", p.seenUntilSequenceId);
        if (p.seenAtMsec != null) {
            n.put("seen_at_msec", p.seenAtMsec);
        }
        putIdentityAndKey(n, p.senderId, p.signingKeyVersion, null, null);
        return ChatJson.MAPPER.writeValueAsString(n);
    }

    private static String buildPrepareConversationKeyChangeJson(ConversationKeyChangeParams p)
            throws Exception {
        ObjectNode n = ChatJson.MAPPER.createObjectNode();
        putPublicKeys(n, p.publicKeys);
        putIdentityAndKey(n, p.senderId, p.signingKeyVersion, null, null);
        if (p.conversationId != null) {
            n.put("conversation_id", p.conversationId);
        }
        putOptionalIds(n, "member_ids", p.memberIds);
        return ChatJson.MAPPER.writeValueAsString(n);
    }

    private static String buildPrepareGroupMembersChangeJson(GroupMembersChangeParams p)
            throws Exception {
        ObjectNode n = ChatJson.MAPPER.createObjectNode();
        putPublicKeys(n, p.publicKeys);
        putIdentityAndKey(n, p.senderId, p.signingKeyVersion, null, null);
        n.put("conversation_id", p.conversationId);
        n.set("new_member_ids", ChatJson.MAPPER.valueToTree(
                p.newMemberIds == null ? Collections.emptyList() : p.newMemberIds));
        n.set("current_member_ids", ChatJson.MAPPER.valueToTree(
                p.currentMemberIds == null ? Collections.emptyList() : p.currentMemberIds));
        n.set("current_admin_ids", ChatJson.MAPPER.valueToTree(
                p.currentAdminIds == null ? Collections.emptyList() : p.currentAdminIds));
        n.set("current_pending_member_ids", ChatJson.MAPPER.valueToTree(
                p.currentPendingMemberIds == null ? Collections.emptyList() : p.currentPendingMemberIds));
        if (p.currentTitle != null) {
            n.put("current_title", p.currentTitle);
        }
        if (p.currentAvatarUrl != null) {
            n.put("current_avatar_url", p.currentAvatarUrl);
        }
        if (p.currentDescription != null) {
            n.put("current_description", p.currentDescription);
        }
        if (p.currentTtlMsec != null) {
            n.put("current_ttl_msec", p.currentTtlMsec);
        }
        // An unset value stays absent in the document (never a false default),
        // so the core signs the null sentinel.
        if (p.currentScreenCaptureBlockingEnabled != null) {
            n.put("current_screen_capture_blocking_enabled", p.currentScreenCaptureBlockingEnabled);
        }
        return ChatJson.MAPPER.writeValueAsString(n);
    }

    private static String buildPrepareGroupCreateJson(GroupCreateParams p) throws Exception {
        ObjectNode n = ChatJson.MAPPER.createObjectNode();
        putPublicKeys(n, p.publicKeys);
        putIdentityAndKey(n, p.senderId, p.signingKeyVersion, null, null);
        n.put("conversation_id", p.conversationId);
        n.set("member_ids", ChatJson.MAPPER.valueToTree(p.memberIds == null ? Collections.emptyList() : p.memberIds));
        n.set("admin_ids", ChatJson.MAPPER.valueToTree(p.adminIds == null ? Collections.emptyList() : p.adminIds));
        if (p.title != null) {
            n.put("title", p.title);
        }
        if (p.ttlMsec != null) {
            n.put("ttl_msec", p.ttlMsec);
        }
        return ChatJson.MAPPER.writeValueAsString(n);
    }
}
