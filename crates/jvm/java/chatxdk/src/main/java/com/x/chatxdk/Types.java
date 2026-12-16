package com.x.chatxdk;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.JsonNode;

import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/** Data types for the Chat SDK public API. */
public final class Types {

    private Types() {}

    /** The user's identity and signing public keys. */
    public static final class PublicKeys {
        /** Base64-encoded identity public key. */
        @JsonProperty("identity")
        public String identity = "";

        /** Base64-encoded signing public key. */
        @JsonProperty("signing")
        public String signing = "";
    }

    /**
     * Registration fields expected by the X API
     * ({@code POST /2/users/{id}/public_keys}).
     */
    public static final class PublicKeyRegistration {
        /** Base64-encoded raw r||s signature over the identity public key. */
        @JsonProperty("identity_public_key_signature")
        public String identityPublicKeySignature = "";

        /** Base64-encoded identity public key (SEC1 or SPKI). */
        @JsonProperty("public_key")
        public String publicKey = "";

        /** Optional fingerprint of the identity public key. */
        @JsonProperty("public_key_fingerprint")
        public String publicKeyFingerprint;

        /** Identifier for how the keys were registered. */
        @JsonProperty("registration_method")
        public String registrationMethod = "";

        /** Base64-encoded signing public key (SEC1 or SPKI). */
        @JsonProperty("signing_public_key")
        public String signingPublicKey = "";

        /** Optional Base64-encoded signature over the signing public key. */
        @JsonProperty("signing_public_key_signature")
        public String signingPublicKeySignature;
    }

    /**
     * Returned by {@link Chat#generateKeypairs}.
     * POST the {@link #publicKey} object to the X API to register keys.
     */
    public static final class PublicKeyRegistrationPayload {
        /** The registration fields to upload to the X API. */
        @JsonProperty("public_key")
        public PublicKeyRegistration publicKey = new PublicKeyRegistration();
    }

    /** Signature metadata for a sent message. */
    public static final class SignatureInfo {
        /** Version of the signing public key used to sign the payload. */
        @JsonProperty("public_key_version")
        public String publicKeyVersion = "";

        /** Signature scheme version. */
        @JsonProperty("signature_version")
        public String signatureVersion = "";
    }

    /**
     * Encrypted message payload ready to POST to the X API.
     * Returned by all {@code encrypt*} methods.
     */
    public static final class SendPayload {
        /**
         * Message id (UUID) the SDK generated and embedded in the signed event. Send it as
         * the message's {@code message_id}, keep it to dedup and to anchor replies, and reuse
         * the same encrypted payload on retries so an id is never minted twice.
         */
        @JsonProperty("message_id")
        public String messageId = "";

        /**
         * The outgoing message as a base64 event: what recipients receive, without the fields
         * the server assigns. Pass it to {@link Chat#encryptFile} or {@link Chat#fileEncryptor}
         * to encrypt the message's files, or to {@link Chat#decryptEvent} to read the message back.
         */
        @JsonProperty("event_b64")
        public String eventB64 = "";

        /**
         * Base64-encoded Thrift {@code MessageCreateEvent} carrying the encrypted contents: the
         * send request's {@code encoded_message_create_event}.
         */
        @JsonProperty("encoded_message_create_event")
        public String encodedMessageCreateEvent = "";

        /** Base64-encoded raw r||s signature over the encrypted content. */
        @JsonProperty("signature")
        public String signature = "";

        /**
         * Base64-encoded Thrift {@code MessageEventSignature}: the send request's
         * {@code encoded_message_event_signature}.
         */
        @JsonProperty("encoded_message_event_signature")
        public String encodedMessageEventSignature = "";

        /** Signing key and signature version metadata for this payload. */
        @JsonProperty("signature_info")
        public SignatureInfo signatureInfo = new SignatureInfo();

        /** Version of the conversation key used to encrypt the content. */
        @JsonProperty("conversation_key_version")
        public String conversationKeyVersion = "";

        /** Whether the X API should send a push notification. */
        @JsonProperty("should_notify")
        public boolean shouldNotify;

        /**
         * Version of the Chat XDK that built this payload.
         */
        @JsonProperty("xdk_version")
        public String xdkVersion = "";

        /** Conversation ID in dash form ({@code A-B} for a 1:1, or {@code g…} for a group) for the X API URL path. */
        @JsonProperty("rest_conversation_id")
        public String restConversationId = "";

        /** Ready-to-POST snake_case JSON request body for {@code POST /2/chat/conversations/{restConversationId}/messages}. */
        @JsonProperty("request_body")
        public JsonNode requestBody;
    }

    /**
     * Signed action authenticating a conversation key change, group change,
     * message delete, or read receipt, shaped as an entry of a request's
     * {@code action_signatures}: the signature is nested under
     * {@code message_event_signature}.
     */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public static final class ActionSignature {
        /** ID of the message carrying the action. */
        @JsonProperty("message_id")
        public String messageId = "";

        /** Base64-encoded Thrift message-event detail that was signed. */
        @JsonProperty("encoded_message_event_detail")
        public String encodedMessageEventDetail = "";

        /** The signature over the action, with its versions and the signer's signing public key. */
        @JsonProperty("message_event_signature")
        public MessageEventSignature messageEventSignature = new MessageEventSignature();
    }

    /**
     * Connected-app signature included on a {@link MessageEventSignature} in connected-app mode.
     */
    public static final class ThirdPartyAppSignature {
        /** Base64 ECDSA signature produced by the connected app owner. */
        @JsonProperty("signature")
        public String signature = "";

        /** Key version of the app owner's X Chat public key. */
        @JsonProperty("public_key_version")
        public String publicKeyVersion = "";

        /** Signature protocol version. */
        @JsonProperty("signature_version")
        public String signatureVersion = "";

        /** Client application ID of the connected app. */
        @JsonProperty("client_application_id")
        @JsonInclude(JsonInclude.Include.NON_NULL)
        public String clientApplicationId;

        /** User ID of the account that owns the connected app. */
        @JsonProperty("owner_user_id")
        @JsonInclude(JsonInclude.Include.NON_NULL)
        public String ownerUserId;
    }

    /** A connected-app entry skipped when preparing conversation keys because its fields or keys were invalid. */
    public static final class SkippedConnectedApp {
        /** Client application ID on the skipped entry (empty if missing). */
        @JsonProperty("client_app_id")
        public String clientAppId = "";

        /** Short explanation of why the entry was skipped. */
        @JsonProperty("reason")
        public String reason = "";
    }

    /**
     * The signature of an {@link ActionSignature}.
     *
     * <p>For direct user actions, the top-level fields are populated and {@link #thirdPartyAppSignature}
     * is null. In connected-app mode, all top-level fields are empty (omitted in JSON) and
     * {@link #thirdPartyAppSignature} carries the signature.
     */
    public static final class MessageEventSignature {
        /** Base64 signature for this action (empty/omitted when {@link #thirdPartyAppSignature} is set). */
        @JsonProperty("signature")
        @JsonInclude(JsonInclude.Include.NON_EMPTY)
        public String signature = "";

        /** Signature version (empty/omitted when {@link #thirdPartyAppSignature} is set). */
        @JsonProperty("signature_version")
        @JsonInclude(JsonInclude.Include.NON_EMPTY)
        public String signatureVersion = "";

        /** Key version of the signer's public key (empty/omitted when {@link #thirdPartyAppSignature} is set). */
        @JsonProperty("public_key_version")
        @JsonInclude(JsonInclude.Include.NON_EMPTY)
        public String publicKeyVersion = "";

        /** Base64 signing public key of the signer (empty/omitted when {@link #thirdPartyAppSignature} is set). */
        @JsonProperty("signing_public_key")
        @JsonInclude(JsonInclude.Include.NON_EMPTY)
        public String signingPublicKey = "";

        /** Present when prepared in connected-app mode (all top-level signature fields are omitted). */
        @JsonProperty("third_party_app_signature")
        @JsonInclude(JsonInclude.Include.NON_NULL)
        public ThirdPartyAppSignature thirdPartyAppSignature;
    }

    /**
     * Signed actions for a request that does not rotate a conversation key.
     * Prefer forwarding {@link #requestBody} directly using {@link #restConversationId} in the URL path.
     */
    public static final class PreparedAction {
        /** The signed action, as the request's {@code action_signatures} entries. */
        @JsonProperty("action_signatures")
        public List<ActionSignature> actionSignatures = Collections.emptyList();

        /** Conversation ID in dash form ({@code A-B} for a 1:1, or {@code g…} for a group) for the X API URL path. */
        @JsonProperty("rest_conversation_id")
        public String restConversationId = "";

        /** Ready-to-POST snake_case JSON request body for this action's X API endpoint. */
        @JsonProperty("request_body")
        public JsonNode requestBody;
    }

    /**
     * A signed group title or description change.
     * Prefer forwarding {@link #requestBody} directly to {@code PUT /2/chat/conversations/{restConversationId}}.
     */
    public static final class PreparedGroupMetadataChange {
        /** Encrypted title or description value (base64). */
        @JsonProperty("encrypted_value")
        public String encryptedValue = "";

        /** Conversation key version used to encrypt the value. */
        @JsonProperty("conversation_key_version")
        public String conversationKeyVersion = "";

        /** Signed action entries for this change. */
        @JsonProperty("action_signatures")
        public List<ActionSignature> actionSignatures = Collections.emptyList();

        /** Group conversation ID for the X API URL path. */
        @JsonProperty("rest_conversation_id")
        public String restConversationId = "";

        /** Ready-to-POST snake_case JSON request body for {@code PUT /2/chat/conversations/{restConversationId}}. */
        @JsonProperty("request_body")
        public JsonNode requestBody;
    }

    /**
     * One connected-app entry from {@code GET /2/users/{id}/public_keys}
     * ({@code connected_apps}).
     */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public static final class ConnectedApp {
        /** The connected app's client application id ({@code client_app_id}). */
        @JsonProperty("client_app_id")
        public String clientAppId = "";

        /** The user id of the account that owns the connected app ({@code owner_id}). */
        @JsonProperty("owner_id")
        public String ownerId = "";

        /** The app owner's base64 identity public key ({@code public_key}). */
        @JsonProperty("public_key")
        public String publicKey = "";

        /** The version of the app owner's public key ({@code public_key_version}). */
        @JsonProperty("public_key_version")
        public String publicKeyVersion = "";

        /** The app owner's base64 signing public key ({@code signing_public_key}). */
        @JsonProperty("signing_public_key")
        public String signingPublicKey = "";

        /**
         * Base64-encoded signature of the signing key over the identity key
         * ({@code identity_public_key_signature}).
         */
        @JsonProperty("identity_public_key_signature")
        public String identityPublicKeySignature = "";

        /** An empty connected app entry, for a JSON mapper to fill. */
        public ConnectedApp() {}

        /** One connected app entry from the X API public keys response. */
        public ConnectedApp(
                String clientAppId,
                String ownerId,
                String publicKey,
                String publicKeyVersion,
                String signingPublicKey,
                String identityPublicKeySignature) {
            this.clientAppId = clientAppId;
            this.ownerId = ownerId;
            this.publicKey = publicKey;
            this.publicKeyVersion = publicKeyVersion;
            this.signingPublicKey = signingPublicKey;
            this.identityPublicKeySignature = identityPublicKeySignature;
        }
    }

    /**
     * A signing key entry for {@link Chat#decryptEvent}, {@link Chat#decryptEvents},
     * {@link Chat#setSigningKeys} and {@link Chat#addSigningKeys}.
     */
    public static final class SigningKeyEntry {
        /** ID of the user this signing key belongs to. */
        @JsonProperty("user_id")
        public final String userId;

        /** Version of the user's signing public key as returned by the X API. */
        @JsonProperty("public_key_version")
        public final String publicKeyVersion;

        /** Base64-encoded signing public key (SEC1 or SPKI). */
        @JsonProperty("public_key")
        public final String publicKey;

        /** Base64-encoded identity public key (SEC1 or SPKI) for this user. */
        @JsonProperty("identity_public_key")
        public final String identityPublicKey;

        /**
         * Base64-encoded raw r||s signature proving the signing key is bound to the
         * identity key. Returned by the X API on the public keys response.
         */
        @JsonProperty("identity_public_key_signature")
        public final String identityPublicKeySignature;

        /** Connected third-party apps authorized for this user. */
        @JsonProperty("connected_apps")
        @JsonInclude(JsonInclude.Include.NON_NULL)
        public List<ConnectedApp> connectedApps;

        /** Version of the {@code connected_apps} list. */
        @JsonProperty("connected_apps_version")
        @JsonInclude(JsonInclude.Include.NON_NULL)
        public String connectedAppsVersion;

        /**
         * List-level binding signature over {@code connected_apps} (store-only; individual apps
         * are verified via each app's {@code identity_public_key_signature}).
         */
        @JsonProperty("connected_apps_binding_signature")
        @JsonInclude(JsonInclude.Include.NON_NULL)
        public String connectedAppsBindingSignature;

        /** A user's signing key, as the X API's public keys response carries it. */
        public SigningKeyEntry(
                String userId,
                String publicKeyVersion,
                String publicKey,
                String identityPublicKey,
                String identityPublicKeySignature) {
            this.userId = Objects.requireNonNull(userId, "userId");
            this.publicKeyVersion = Objects.requireNonNull(publicKeyVersion, "publicKeyVersion");
            this.publicKey = Objects.requireNonNull(publicKey, "publicKey");
            this.identityPublicKey = Objects.requireNonNull(identityPublicKey, "identityPublicKey");
            this.identityPublicKeySignature =
                    Objects.requireNonNull(identityPublicKeySignature, "identityPublicKeySignature");
        }

        /** Attach connected third-party apps authorized for this user. */
        public SigningKeyEntry withConnectedApps(List<ConnectedApp> connectedApps) {
            this.connectedApps = connectedApps;
            return this;
        }

        /** Attach the version of the {@code connected_apps} list. */
        public SigningKeyEntry withConnectedAppsVersion(String connectedAppsVersion) {
            this.connectedAppsVersion = connectedAppsVersion;
            return this;
        }

        /** Attach the binding signature over the {@code connected_apps} list. */
        public SigningKeyEntry withConnectedAppsBindingSignature(String connectedAppsBindingSignature) {
            this.connectedAppsBindingSignature = connectedAppsBindingSignature;
            return this;
        }
    }

    /** Public key entry for the prepare methods ({@link Chat#prepareConversationKeyChange}). */
    public static final class PublicKeyInput {
        /** ID of the user this public key belongs to. */
        @JsonProperty("user_id")
        public final String userId;

        /** Base64-encoded identity public key (SEC1 or SPKI): the X API's {@code public_key}. */
        @JsonProperty("identity_public_key")
        public final String identityPublicKey;

        /** The key's version, as the X API returns it. */
        @JsonProperty("public_key_version")
        public final String publicKeyVersion;

        /**
         * Connected third-party apps authorized for this user ({@code connected_apps}).
         * When {@code null}, prepare calls fall back to connected apps stored for this user.
         */
        @JsonProperty("connected_apps")
        @JsonInclude(JsonInclude.Include.NON_NULL)
        public List<ConnectedApp> connectedApps;

        /** A user's identity key and its version, as the X API returns them. */
        public PublicKeyInput(String userId, String identityPublicKey, String publicKeyVersion) {
            this.userId = Objects.requireNonNull(userId, "userId");
            this.identityPublicKey = Objects.requireNonNull(identityPublicKey, "identityPublicKey");
            this.publicKeyVersion = Objects.requireNonNull(publicKeyVersion, "publicKeyVersion");
        }

        /** Attach connected third-party apps authorized for this user. */
        public PublicKeyInput withConnectedApps(List<ConnectedApp> connectedApps) {
            this.connectedApps = connectedApps;
            return this;
        }
    }

    /**
     * Returned by {@link Chat#prepareConversationKeyChange},
     * {@link Chat#prepareGroupCreate}, {@link Chat#prepareGroupMembersChange}, and
     * {@link Chat#prepareGroupMembersRemove}. Carries everything needed to POST the change.
     */
    public static final class PreparedConversationChange {
        /** Conversation id the change applies to (derived for a one-to-one, or the id you passed). */
        @JsonProperty("conversation_id")
        public String conversationId = "";

        /**
         * Raw 32-byte conversation key the call generated. Unlike a String, the array
         * can be zeroed once no longer needed. It is secret, so serializing this object to JSON
         * leaves it out.
         */
        @JsonProperty(value = "conversation_key", access = JsonProperty.Access.WRITE_ONLY)
        public byte[] conversationKey;

        /** Version assigned to the conversation key. */
        @JsonProperty("conversation_key_version")
        public String conversationKeyVersion = "";

        /** The conversation key encrypted once per participant. */
        @JsonProperty("conversation_participant_keys")
        public List<ConversationParticipantKey> conversationParticipantKeys = Collections.emptyList();

        /**
         * The conversation key encrypted once per connected-app owner
         * ({@code connected_app_conversation_keys}), present when any participant has connected
         * apps; empty otherwise.
         */
        @JsonProperty("connected_app_conversation_keys")
        @JsonInclude(JsonInclude.Include.NON_EMPTY)
        public List<ConversationParticipantKey> connectedAppConversationKeys = Collections.emptyList();

        /** Action signatures authenticating the change, ready to POST. */
        @JsonProperty("action_signatures")
        public List<ActionSignature> actionSignatures = Collections.emptyList();

        /**
         * Set by {@link Chat#prepareGroupCreate} and
         * {@link Chat#prepareGroupMembersChange} when the params carry a title: the
         * title encrypted under the new conversation key, base64, the
         * {@code group_name} a create request sends and the {@code encrypted_title}
         * an add-members request sends; otherwise {@code null}.
         */
        @JsonProperty("encrypted_title")
        @JsonInclude(JsonInclude.Include.NON_NULL)
        public String encryptedTitle;

        /**
         * Set by {@link Chat#prepareGroupMembersChange} when the params carry a
         * description: the description encrypted under the new conversation key,
         * base64, as the signed member add carries it; otherwise {@code null}.
         */
        @JsonProperty("encrypted_description")
        @JsonInclude(JsonInclude.Include.NON_NULL)
        public String encryptedDescription;

        /** Conversation ID in dash form ({@code A-B} for a 1:1, or {@code g…} for a group) for the X API URL path. */
        @JsonProperty("rest_conversation_id")
        public String restConversationId = "";

        /** Ready-to-POST snake_case JSON request body (includes connected-app keys when present, never the conversation key). */
        @JsonProperty("request_body")
        public JsonNode requestBody;

        /** Connected-app entries skipped because their fields or keys were invalid. */
        @JsonProperty("skipped_connected_apps")
        @JsonInclude(JsonInclude.Include.NON_EMPTY)
        public List<SkippedConnectedApp> skippedConnectedApps = Collections.emptyList();
    }

    /**
     * Conversation keys from {@link Chat#extractConversationKeys} or nested inside
     * {@link DecryptEventsResult}: the conversation keys a batch's key changes carry, and the
     * key version to encrypt with.
     *
     * <p>{@link #keysByConversation} and {@link #latestVersions} are keyed by conversation id, in
     * the form events carry: a group's {@code g…} id, and a one-to-one's two user ids ordered
     * numerically and colon-separated. {@link #keys} and {@link #latestVersion} hold the same
     * without the conversation id, for a batch whose events all belong to one conversation.
     */
    public static final class ConversationKeyBundle {
        /**
         * Version string &#8594; raw 32-byte conversation key, over every conversation of the
         * batch. A version that key changes of more than one conversation carry is left out,
         * because a lookup by version alone cannot say which conversation's key it wants: read
         * {@link #keysByConversation}.
         */
        public Map<String, byte[]> keys = Collections.emptyMap();

        /**
         * Conversation id &#8594; version string &#8594; raw 32-byte conversation key: each key
         * under the conversation of the key change that carries it, so two conversations' keys
         * at one version stay apart.
         */
        public Map<String, Map<String, byte[]>> keysByConversation = Collections.emptyMap();

        /**
         * The version to encrypt with, when every event of the batch belongs to one conversation:
         * that conversation's entry in {@link #latestVersions}, {@code null} when it has none.
         * {@code null} for a batch whose events belong to more than one conversation, where one
         * version cannot name each conversation's key: read {@link #latestVersions}.
         */
        public String latestVersion;

        /**
         * Conversation id &#8594; the version to encrypt with there. From
         * {@link Chat#decryptEvents}, the newest version whose key change verified; a
         * conversation without one has no entry. From {@link Chat#extractConversationKeys},
         * which checks no signature, each conversation's highest version in the batch.
         */
        public Map<String, String> latestVersions = Collections.emptyMap();
    }

    /** Width and height from {@link ChatXdkUtilities#detectImageDimensions}. */
    public static final class ImageDimensions {
        /** Image width in pixels. */
        @JsonProperty("width")
        public long width;

        /** Image height in pixels. */
        @JsonProperty("height")
        public long height;

        public ImageDimensions() {}
    }

    /** One event {@link Chat#decryptEvents} decrypted, of any event type. */
    public static final class DecryptedEvent {
        /** The decrypted event JSON ({@code type}, &#8230;). */
        public JsonNode event;

        /** Original webhook base64 payload when present. */
        public String originalB64;
    }

    /** Why a key change's signature did not verify. */
    public enum UnverifiedKeyChangeReason {
        /**
         * None of the signing keys the call verified with is the sender's at the key version the
         * signature names: pass that user's public keys as signing keys and decrypt again.
         */
        MissingSigningKey,
        /**
         * The sender's signing key at that key version was among the signing keys, but its
         * identity binding does not verify, so the call left it out: it is in
         * {@link DecryptEventsResult#rejectedSigningKeys}. Fetching the same entry again changes
         * nothing.
         */
        RejectedSigningKey,
        /** The signature does not verify against the sender's signing key. */
        InvalidSignature,
        /**
         * The key change carries no signature, or one this SDK cannot check: an unsupported
         * signature version, or one below the first whose payload a recipient can rebuild.
         */
        Unverifiable
    }

    /**
     * A key change in a {@link Chat#decryptEvents} batch whose key this identity decrypted but
     * whose signature did not verify.
     */
    public static final class UnverifiedKeyChange {
        /** Why its signature did not verify. */
        @JsonProperty("reason")
        public UnverifiedKeyChangeReason reason;

        /**
         * Whether its key was left out of {@link DecryptEventsResult#conversationKeys}, so the
         * messages of its conversation under that key version did not decrypt. A key that was
         * kept decrypts messages but never becomes the version to encrypt with.
         */
        @JsonProperty("key_dropped")
        public boolean keyDropped;

        /** The conversation the key change belongs to. */
        @JsonProperty("conversation_id")
        public String conversationId;

        /** The conversation key version the key change carries. */
        @JsonProperty("conversation_key_version")
        public String conversationKeyVersion = "";

        /** The user who signed the key change: the member who made it. */
        @JsonProperty("sender_id")
        public String senderId;

        /** The version of that user's signing key the signature names. */
        @JsonProperty("public_key_version")
        public String publicKeyVersion;
    }

    /** Why this identity could not decrypt the conversation key a key change carries. */
    public enum UndecryptableKeyChangeReason {
        /** No identity key is loaded: load or unlock the keys, then decrypt again. */
        Locked,
        /**
         * The key change holds no key for this chat's user, the user {@link Chat#setIdentity}
         * names; without a session identity, it holds no key at all. The user was not a member
         * when the key change was made.
         */
        NotARecipient,
        /**
         * The key change holds keys for this chat's user, or for some user when no session
         * identity names one, but none at this chat's key version: it was made for another
         * registration of the user's keys. Check the key version given to
         * {@link Chat#setIdentity} or {@link Chat#importKeys}.
         */
        OtherKeyVersion,
        /**
         * A key the key change holds for this chat's key version does not decrypt under the
         * loaded identity key: the loaded private key is not the one registered at that version.
         */
        DecryptionFailed
    }

    /**
     * A key change in a {@link Chat#decryptEvents} batch whose conversation key this identity
     * could not decrypt.
     */
    public static final class UndecryptableKeyChange {
        /** Why its key could not be decrypted. */
        @JsonProperty("reason")
        public UndecryptableKeyChangeReason reason;

        /** The conversation the key change belongs to. */
        @JsonProperty("conversation_id")
        public String conversationId;

        /** The conversation key version the key change carries. */
        @JsonProperty("conversation_key_version")
        public String conversationKeyVersion = "";

        /** The user who made the key change. */
        @JsonProperty("sender_id")
        public String senderId;
    }

    /**
     * A signing key a {@link Chat#decryptEvents} call left out of verification because its
     * identity binding does not verify: {@link SigningKeyEntry#identityPublicKeySignature} is
     * not the signing key's signature over {@link SigningKeyEntry#identityPublicKey}.
     */
    public static final class RejectedSigningKey {
        /** The entry's {@link SigningKeyEntry#userId}. */
        @JsonProperty("user_id")
        public String userId = "";

        /** The entry's {@link SigningKeyEntry#publicKeyVersion}. */
        @JsonProperty("public_key_version")
        public String publicKeyVersion = "";
    }

    /**
     * A signing key a {@link Chat#decryptEvents} call did not have: an event's signature names
     * it, and it was not among the signing keys the call verified with. Fetch the user's public
     * keys ({@code GET /2/users/{id}/public_keys}), add them with {@link Chat#addPublicKeys}, and
     * decrypt again.
     */
    public static final class MissingSigningKey {
        /** The user who sent the event, whose signing key it is. */
        @JsonProperty("user_id")
        public String userId = "";

        /** The version of that user's key the signature names. */
        @JsonProperty("public_key_version")
        public String publicKeyVersion = "";
    }

    /**
     * One of a user's public keys, as the X API returns it in the {@code data} array of
     * {@code GET /2/users/{id}/public_keys}. A record converts from the API's JSON with
     * {@code new ObjectMapper().treeToValue(node, PublicKeyRecord.class)}: the fields are read
     * under the API's names, {@code public_key_version} may be written as a string or a number,
     * and any other field, such as {@code juicebox_config}, is ignored. Pass the records to
     * {@link Chat#addPublicKeys}, or return them from a {@link PublicKeyResolver}; a record that
     * lacks its key version, identity key or signing key is left out there.
     */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public static final class PublicKeyRecord {
        /** The version of this key: the API's {@code public_key_version}. */
        @JsonProperty("public_key_version")
        public String publicKeyVersion = "";

        /** Base64-encoded identity public key: the API's {@code public_key}. */
        @JsonProperty("public_key")
        public String publicKey = "";

        /** Base64-encoded signing public key: the API's {@code signing_public_key}. */
        @JsonProperty("signing_public_key")
        public String signingPublicKey = "";

        /**
         * Base64-encoded signature of the signing key over the identity key, which binds the
         * two: the API's {@code identity_public_key_signature}.
         */
        @JsonProperty("identity_public_key_signature")
        public String identityPublicKeySignature = "";

        /** Connected third-party apps authorized for this user: the API's {@code connected_apps}. */
        @JsonProperty("connected_apps")
        @JsonInclude(JsonInclude.Include.NON_NULL)
        public List<ConnectedApp> connectedApps;

        /** Version of the {@code connected_apps} list: the API's {@code connected_apps_version}. */
        @JsonProperty("connected_apps_version")
        @JsonInclude(JsonInclude.Include.NON_NULL)
        public String connectedAppsVersion;

        /**
         * List-level binding signature over {@code connected_apps}: the API's
         * {@code connected_apps_binding_signature} (store-only; individual apps are verified via
         * each app's {@code identity_public_key_signature}).
         */
        @JsonProperty("connected_apps_binding_signature")
        @JsonInclude(JsonInclude.Include.NON_NULL)
        public String connectedAppsBindingSignature;

        /** An empty record, for a JSON mapper to fill. */
        public PublicKeyRecord() {}

        /** A record of the four values the SDK reads. */
        public PublicKeyRecord(
                String publicKeyVersion,
                String publicKey,
                String signingPublicKey,
                String identityPublicKeySignature) {
            this.publicKeyVersion = publicKeyVersion;
            this.publicKey = publicKey;
            this.signingPublicKey = signingPublicKey;
            this.identityPublicKeySignature = identityPublicKeySignature;
        }

        /** Attach connected third-party apps authorized for this user. */
        public PublicKeyRecord withConnectedApps(List<ConnectedApp> connectedApps) {
            this.connectedApps = connectedApps;
            return this;
        }

        /** Attach the version of the {@code connected_apps} list. */
        public PublicKeyRecord withConnectedAppsVersion(String connectedAppsVersion) {
            this.connectedAppsVersion = connectedAppsVersion;
            return this;
        }

        /** Attach the binding signature over the {@code connected_apps} list. */
        public PublicKeyRecord withConnectedAppsBindingSignature(String connectedAppsBindingSignature) {
            this.connectedAppsBindingSignature = connectedAppsBindingSignature;
            return this;
        }
    }

    /**
     * Result of {@link Chat#decryptEvents}. {@link #errors}, {@link #unverifiedKeyChanges},
     * {@link #undecryptableKeyChanges} and {@link #missingSigningKeys} are keyed by an event's
     * index in the batch, as a string, and {@link #rejectedSigningKeys} by a signing key's index,
     * as a string. Each is empty when it has nothing to report.
     */
    public static final class DecryptEventsResult {
        /** The events that decrypted, in batch order, of every event type. */
        public List<DecryptedEvent> events = Collections.emptyList();

        /** Extracted keys and {@link ConversationKeyBundle#latestVersion}. */
        public ConversationKeyBundle conversationKeys = new ConversationKeyBundle();

        /**
         * String indices into the input batch, with their errors, for the events left out of
         * {@link #events}: one that failed, or one decrypt drops, such as a member removal's
         * title or description re-encrypted under the new key.
         */
        public Map<String, String> errors = Collections.emptyMap();

        /**
         * String indices into the input batch, with their key changes, for the key changes whose
         * signature did not verify: why, and whether its key was dropped.
         */
        public Map<String, UnverifiedKeyChange> unverifiedKeyChanges = Collections.emptyMap();

        /**
         * String indices into the input batch, with their key changes, for the key changes whose
         * conversation key this identity could not decrypt: why. Such a key change gives the
         * batch no key, so the messages of its conversation under its key version did not
         * decrypt.
         */
        public Map<String, UndecryptableKeyChange> undecryptableKeyChanges = Collections.emptyMap();

        /**
         * String indices into the signing keys the call verified with
         * ({@link DecryptEventsParams#signingKeys}, or the stored ones when it was given none),
         * with their signing keys, for the ones it left out because their identity binding does
         * not verify. An event signed with such a key does not verify.
         */
        public Map<String, RejectedSigningKey> rejectedSigningKeys = Collections.emptyMap();

        /**
         * String indices into the input batch, with the signing key each event's signature
         * names, for the events, of any signed type, whose sender's signing key at that version
         * was not among the signing keys the call verified with. Under the default
         * reject-unverified policy such an event is in {@link #errors}; otherwise it is in
         * {@link #events}, unverified. A key change listed here is also in
         * {@link #unverifiedKeyChanges} when this identity decrypted its key.
         * {@link Chat#missingPublicKeys} reads the users to fetch keys for from this map.
         */
        public Map<String, MissingSigningKey> missingSigningKeys = Collections.emptyMap();
    }

    /** One conversation key record. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public static final class ConversationKeyRecord {
        @JsonProperty("key_version")
        public String keyVersion = "";

        @JsonProperty("conversation_id")
        public String conversationId = "";

        @JsonProperty("encoded_event")
        public String encodedEvent = "";

        public ConversationKeyRecord() {}

        public ConversationKeyRecord(String keyVersion, String conversationId, String encodedEvent) {
            this.keyVersion = keyVersion;
            this.conversationId = conversationId;
            this.encodedEvent = encodedEvent;
        }
    }

    /** Send problem passed to {@link Chat#recoverSend}. */
    public enum SendProblem {
        @JsonProperty("conversation_key_out_of_date")
        CONVERSATION_KEY_OUT_OF_DATE("conversation_key_out_of_date"),
        @JsonProperty("recipient_key_changed")
        RECIPIENT_KEY_CHANGED("recipient_key_changed");

        private final String wireValue;

        SendProblem(String wireValue) {
            this.wireValue = wireValue;
        }

        public String wireValue() {
            return wireValue;
        }
    }

    /** Action returned by {@link Chat#recoverSend}. */
    public enum SendRecoveryAction {
        @JsonProperty("reencrypt")
        REENCRYPT,
        @JsonProperty("rotate_key")
        ROTATE_KEY
    }

    /** Parameters for {@link Chat#recoverSend}. */
    public static final class RecoverSendParams {
        public String conversationId;
        public SendProblem problem;
        public List<String> memberIds;
        public List<ConversationKeyRecord> conversationKeys;
        public Map<String, List<PublicKeyRecord>> publicKeys;
        public String senderId;
        public String signingKeyVersion;

        public RecoverSendParams(String conversationId, SendProblem problem) {
            this.conversationId = conversationId;
            this.problem = problem;
        }

        public RecoverSendParams memberIds(List<String> memberIds) {
            this.memberIds = memberIds;
            return this;
        }

        public RecoverSendParams conversationKeys(List<ConversationKeyRecord> conversationKeys) {
            this.conversationKeys = conversationKeys;
            return this;
        }

        public RecoverSendParams publicKeys(Map<String, List<PublicKeyRecord>> publicKeys) {
            this.publicKeys = publicKeys;
            return this;
        }

        public RecoverSendParams senderId(String senderId) {
            this.senderId = senderId;
            return this;
        }

        public RecoverSendParams signingKeyVersion(String signingKeyVersion) {
            this.signingKeyVersion = signingKeyVersion;
            return this;
        }
    }

    /** Result of {@link Chat#recoverSend}. */
    public static final class SendRecovery {
        public SendRecoveryAction action;
        public String conversationKeyVersion = "";
        public PreparedConversationChange keyChange;
    }

    /**
     * A group title or description as a received group change carries it: the
     * {@code title} of a {@code Created} change, the {@code new_title} of a
     * {@code TitleChanged} one and the {@code new_description} of a
     * {@code DescriptionChanged} one. A value converts from the decrypted event JSON with
     * {@code new ObjectMapper().treeToValue(node, GroupText.class)}. {@code kind}
     * {@code "Text"} carries {@link #text}: the value decrypted, or the plaintext an event
     * that names no key version carries. {@code kind} {@code "Unavailable"} carries
     * {@link #raw}: a value the SDK could not decrypt, as the event carries it. 0.5.x apps
     * sent titles as plaintext while naming a key version, so show {@link #raw} when a title
     * isn't decryptable. A member removal re-encrypts the title and description under the new
     * key; those re-encryptions aren't changes, and decrypt drops them.
     */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public static final class GroupText {
        /** {@code "Text"} or {@code "Unavailable"}. */
        @JsonProperty("kind")
        public String kind;

        /** The decrypted or plaintext value, for {@code "Text"}. */
        @JsonProperty("text")
        public String text;

        /** The value as the event carries it, for {@code "Unavailable"}. */
        @JsonProperty("raw")
        public String raw;
    }

    /**
     * One participant's copy of a conversation key, encrypted to their identity key: an entry of
     * the X API's {@code conversation_participant_keys}. A prepared change carries these for its
     * request, and a received key change carries them in its decrypted JSON.
     */
    public static final class ConversationParticipantKey {
        /** ID of the participant. */
        @JsonProperty("user_id")
        public String userId = "";

        /** Base64-encoded conversation key encrypted to the participant (ECIES). */
        @JsonProperty("encrypted_conversation_key")
        public String encryptedConversationKey = "";

        /** Version of the participant's public key used to encrypt the conversation key. */
        @JsonProperty("public_key_version")
        public String publicKeyVersion = "";
    }

    /**
     * Rich-text entity (URL, mention, hashtag, etc.) descriptor.
     * {@link #start} and {@link #end} are a non-empty half-open range {@code [start, end)} of
     * UTF-16 code units in the text — the same indexing Java and Kotlin {@code String} methods
     * ({@code indexOf}, {@code length()}) use — so {@code 0 <= start < end <= text.length()} and
     * neither offset may split a UTF-16 surrogate pair; other offsets fail the call with a
     * {@link ChatXdkException} of kind {@code INVALID_INPUT}.
     */
    public static final class EntityDescriptor {
        /** UTF-16 code-unit offset into the text where the entity begins (inclusive). */
        public final int start;

        /** UTF-16 code-unit offset into the text where the entity ends (exclusive). */
        public final int end;

        /**
         * One of: "url", "mention", "hashtag", "cashtag", "email", "address", "phone_number".
         * Any other value, an empty one included, fails the call with a {@link ChatXdkException}
         * of kind {@code INVALID_INPUT} naming it.
         */
        public final String entityType;

        /** Describe an entity of {@code entityType} spanning UTF-16 code units {@code [start, end)}. */
        public EntityDescriptor(int start, int end, String entityType) {
            this.start = start;
            this.end = end;
            this.entityType = Objects.requireNonNull(entityType, "entityType");
        }
    }

    /**
     * Attachment descriptor, created by {@link #media}, {@link #urlCard} or {@link #post}.
     *
     * <p>A URL card with an empty {@code url}, or a post with neither {@code restId} nor
     * {@code postUrl}, fails the send with a {@link ChatXdkException} of kind
     * {@code INVALID_INPUT}.
     */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public static final class AttachmentDescriptor {
        /** Attachment kind: one of "media", "url", or "post". */
        @JsonProperty("attachment_type")
        public final String attachmentType;

        /** Media hash key identifying the uploaded media. */
        @JsonProperty("media_hash_key")
        public final String mediaHashKey;

        /** Media width in pixels. A negative one fails the send with {@code INVALID_INPUT}. */
        @JsonProperty("width")
        public final Long width;

        /** Media height in pixels. A negative one fails the send with {@code INVALID_INPUT}. */
        @JsonProperty("height")
        public final Long height;

        /**
         * Size of the encrypted media file in bytes: {@code encryptedFileSize} of its size. 0 or
         * less fails the send with a {@link ChatXdkException} of kind {@code INVALID_INPUT}.
         */
        @JsonProperty("filesize_bytes")
        public final Long filesizeBytes;

        /**
         * Media file name. An empty one fails the send with a {@link ChatXdkException} of kind
         * {@code INVALID_INPUT}.
         */
        @JsonProperty("filename")
        public final String filename;

        /** 1=image, 2=gif, 3=video, 4=audio, 5=file, 6=svg. */
        @JsonProperty("media_type")
        public final Integer mediaType;

        /** Media duration in milliseconds (for audio/video). */
        @JsonProperty("duration_millis")
        public final Long durationMillis;

        /**
         * Base64 SHA-256 of the media file's plaintext bytes, which recipients can check the
         * decrypted file against. The message carries and signs it, and the message is built
         * before its files are encrypted, so the caller hashes the file. One that is not the
         * base64 of 32 bytes fails the send with a {@link ChatXdkException} of kind
         * {@code INVALID_INPUT}.
         */
        @JsonProperty("plaintext_sha256")
        public final String plaintextSha256;

        /** URL for a URL-card attachment. */
        @JsonProperty("url")
        public final String url;

        /** Display title for a URL-card attachment. */
        @JsonProperty("display_title")
        public final String displayTitle;

        /** Encrypted banner (preview) image for a URL-card attachment. */
        @JsonProperty("banner_image")
        public final UrlAttachmentImageDescriptor bannerImage;

        /** Encrypted favicon image for a URL-card attachment. */
        @JsonProperty("favicon_image")
        public final UrlAttachmentImageDescriptor faviconImage;

        /** Numeric post (tweet) ID for a post attachment. */
        @JsonProperty("rest_id")
        public final String restId;

        /** Canonical post (tweet) URL for a post attachment. */
        @JsonProperty("post_url")
        public final String postUrl;

        private AttachmentDescriptor(
                String attachmentType,
                String mediaHashKey,
                Long width,
                Long height,
                Long filesizeBytes,
                String filename,
                Integer mediaType,
                Long durationMillis,
                String plaintextSha256,
                String url,
                String displayTitle,
                UrlAttachmentImageDescriptor bannerImage,
                UrlAttachmentImageDescriptor faviconImage,
                String restId,
                String postUrl) {
            this.attachmentType = attachmentType;
            this.mediaHashKey = mediaHashKey;
            this.width = width;
            this.height = height;
            this.filesizeBytes = filesizeBytes;
            this.filename = filename;
            this.mediaType = mediaType;
            this.durationMillis = durationMillis;
            this.plaintextSha256 = plaintextSha256;
            this.url = url;
            this.displayTitle = displayTitle;
            this.bannerImage = bannerImage;
            this.faviconImage = faviconImage;
            this.restId = restId;
            this.postUrl = postUrl;
        }

        /** Create a media attachment. {@code mediaType} and {@code durationMillis} may be null. */
        public static AttachmentDescriptor media(
                String mediaHashKey,
                long width,
                long height,
                long filesizeBytes,
                String filename,
                Integer mediaType,
                Long durationMillis) {
            return media(mediaHashKey, width, height, filesizeBytes, filename, mediaType, durationMillis, null);
        }

        /**
         * Create a media attachment that carries the base64 SHA-256 of the file's plaintext bytes.
         * {@code mediaType}, {@code durationMillis} and {@code plaintextSha256} may be null.
         */
        public static AttachmentDescriptor media(
                String mediaHashKey,
                long width,
                long height,
                long filesizeBytes,
                String filename,
                Integer mediaType,
                Long durationMillis,
                String plaintextSha256) {
            return new AttachmentDescriptor(
                    "media",
                    Objects.requireNonNull(mediaHashKey, "mediaHashKey"),
                    width,
                    height,
                    filesizeBytes,
                    Objects.requireNonNull(filename, "filename"),
                    mediaType,
                    durationMillis,
                    plaintextSha256,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null);
        }

        /** Create a URL card attachment. {@code displayTitle} may be null. */
        public static AttachmentDescriptor urlCard(String url, String displayTitle) {
            return urlCard(url, displayTitle, null, null);
        }

        /**
         * Create a URL card attachment with encrypted preview images, either of which may be null.
         * Supplying a display title plus a banner image makes receiving clients render a full
         * clickable preview card: start the image's upload to the conversation's media store,
         * reference the media hash key it returns, then encrypt the image with
         * {@link Chat#encryptFile} and the message's {@link SendPayload#eventB64} and finish the
         * upload.
         */
        public static AttachmentDescriptor urlCard(
                String url,
                String displayTitle,
                UrlAttachmentImageDescriptor bannerImage,
                UrlAttachmentImageDescriptor faviconImage) {
            return new AttachmentDescriptor(
                    "url",
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    Objects.requireNonNull(url, "url"),
                    displayTitle,
                    bannerImage,
                    faviconImage,
                    null,
                    null);
        }

        /** Create a post/tweet attachment from its {@code restId}, its {@code postUrl}, or both. */
        public static AttachmentDescriptor post(String restId, String postUrl) {
            return new AttachmentDescriptor(
                    "post", null, null, null, null, null, null, null, null, null, null, null, null,
                    restId, postUrl);
        }
    }

    /**
     * An encrypted preview image (banner or favicon) referenced by a URL card
     * attachment via its media hash key.
     *
     * <p>{@code filesizeBytes} and {@code filename} are required alongside
     * {@code mediaHashKey}: receiving clients' shared ingest silently discards
     * the whole preview image when either is missing on the wire, so a send fails
     * with a {@link ChatXdkException} of kind {@code INVALID_INPUT} when the filename
     * is empty, the size isn't above 0, or a width or height is negative.
     */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public static final class UrlAttachmentImageDescriptor {
        /** Media hash key the image's upload started with. */
        @JsonProperty("media_hash_key")
        public final String mediaHashKey;

        /** Size of the encrypted image in bytes: {@code encryptedFileSize} of the image's size. */
        @JsonProperty("filesize_bytes")
        public final long filesizeBytes;

        /** Original filename of the image. */
        @JsonProperty("filename")
        public final String filename;

        /** Image width in pixels, or null when not known. */
        @JsonProperty("width")
        public Long width;

        /** Image height in pixels, or null when not known. */
        @JsonProperty("height")
        public Long height;

        /**
         * Describe the image whose upload started with {@code mediaHashKey}: {@code filesizeBytes}
         * is the encrypted image's size, {@code encryptedFileSize} of the image's size, and
         * {@code filename} its original name. Set {@link #width} and {@link #height} when known.
         */
        public UrlAttachmentImageDescriptor(String mediaHashKey, long filesizeBytes, String filename) {
            this.mediaHashKey = Objects.requireNonNull(mediaHashKey, "mediaHashKey");
            this.filesizeBytes = filesizeBytes;
            this.filename = Objects.requireNonNull(filename, "filename");
        }
    }

    /**
     * A quick reply carried by a text message: set exactly one of
     * {@link #request} (offering selectable options) or {@link #response}
     * (selecting one). The JSON shape matches the {@code quick_reply} of
     * decrypted text content, so a received value converts with
     * {@code new ObjectMapper().treeToValue(node, QuickReply.class)} and can be
     * sent back unchanged.
     */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public static final class QuickReply {
        /** A request offering selectable options. */
        @JsonProperty("request")
        public QuickReplyRequest request;

        /** A response selecting one of the offered options. */
        @JsonProperty("response")
        public QuickReplyResponse response;

        /** Create a quick reply that offers {@code options}. */
        public static QuickReply request(QuickReplyOptionsRequest options) {
            QuickReply q = new QuickReply();
            q.request = new QuickReplyRequest();
            q.request.options = options;
            return q;
        }

        /** Create a quick reply that answers a request with {@code options}. */
        public static QuickReply response(QuickReplyOptionsResponse options) {
            QuickReply q = new QuickReply();
            q.response = new QuickReplyResponse();
            q.response.options = options;
            return q;
        }
    }

    /** A quick-reply request offering a set of selectable options. */
    public static final class QuickReplyRequest {
        /** The offered options. */
        @JsonProperty("options")
        public QuickReplyOptionsRequest options = new QuickReplyOptionsRequest();
    }

    /** A quick-reply response selecting a previously offered option. */
    public static final class QuickReplyResponse {
        /** The selected option. */
        @JsonProperty("options")
        public QuickReplyOptionsResponse options = new QuickReplyOptionsResponse();
    }

    /** The options offered by a quick-reply request. */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public static final class QuickReplyOptionsRequest {
        /** ID of this request. */
        @JsonProperty("id")
        public String id;

        /** The selectable options. */
        @JsonProperty("options")
        public List<QuickReplyOption> options;
    }

    /** The option selected in a quick-reply response. */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public static final class QuickReplyOptionsResponse {
        /** ID of the request being answered. */
        @JsonProperty("request_id")
        public String requestId;

        /** Opaque metadata for the selection. */
        @JsonProperty("metadata")
        public String metadata;

        /** ID of the selected option. */
        @JsonProperty("selected_option_id")
        public String selectedOptionId;
    }

    /** A single selectable quick-reply option. */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public static final class QuickReplyOption {
        /** ID of this option. */
        @JsonProperty("id")
        public String id;

        /** Text shown for the option. */
        @JsonProperty("label")
        public String label;

        /** Opaque metadata for this option. */
        @JsonProperty("metadata")
        public String metadata;

        /** Description shown with the option. */
        @JsonProperty("description")
        public String description;
    }

    /**
     * A call-to-action button (label plus URL) attached to a text message. The JSON shape matches
     * the {@code ctas} entries of decrypted text content, so a received value converts with
     * {@code new ObjectMapper().treeToValue(node, CallToAction.class)} and can be sent back
     * unchanged.
     */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public static final class CallToAction {
        /** Display label shown on the button. */
        @JsonProperty("label")
        public String label;

        /** Target URL opened when the button is tapped. */
        @JsonProperty("url")
        public String url;

        /** An empty CTA, for a JSON mapper to fill. */
        public CallToAction() {}

        /** Create a call-to-action button with its display label and target URL. */
        public CallToAction(String label, String url) {
            this.label = label;
            this.url = url;
        }
    }

    /**
     * Parameters for {@link Chat#encryptMessage}.
     *
     * <p>The constructor takes the required fields; identity and key overrides
     * ({@link #senderId}/{@link #signingKeyVersion} and
     * {@link #conversationKey}/{@link #conversationKeyVersion}) are optional
     * and resolve from the session identity ({@link Chat#setIdentity}) and the
     * opt-in key cache ({@link Chat#setCacheKeys}) when null.
     */
    public static final class EncryptMessageParams {
        /** ID of the conversation the message belongs to. */
        public final String conversationId;

        /** The plaintext message body. */
        public final String text;

        /** User ID of the sender; resolves from the session identity when null. */
        public String senderId;

        /** Version of the sender's signing key; resolves from the session identity when null. */
        public String signingKeyVersion;

        /**
         * Raw 32-byte conversation key; resolves from the key cache when null
         * (set together with {@link #conversationKeyVersion}).
         */
        public byte[] conversationKey;

        /** Version of the conversation key; resolves from the key cache when null. */
        public String conversationKeyVersion;

        /**
         * Rich-text entities (URLs, mentions, hashtags, cashtags, emails) to embed.
         * Extracted automatically from {@link #text} when null; an explicit list overrides
         * extraction, and an empty list sends none.
         */
        public List<EntityDescriptor> entities;

        /**
         * Optional attachments: posts, links, and files (media, and link-card images). Each file
         * names the media hash key its upload started with; encrypt the files afterwards with
         * {@link Chat#encryptFile} or {@link Chat#fileEncryptor}. Upload each file for one
         * message only: reusing another message's uploads can give this message that message's
         * id.
         */
        public List<AttachmentDescriptor> attachments;

        /** Optional quick reply: a request offering options, or a response selecting one. */
        public QuickReply quickReply;

        /** Optional call-to-action buttons (label plus URL) attached to the message. */
        public List<CallToAction> ctas;

        /** Whether to send a push notification. Defaults to true. */
        public Boolean shouldNotify;

        /** Time-to-live for disappearing messages in milliseconds. */
        public Long ttlMsec;

        /**
         * Create params with the required fields; all optional fields default to null.
         *
         * @param conversationId ID of the conversation the message belongs to.
         * @param text Plaintext message body to encrypt.
         */
        public EncryptMessageParams(String conversationId, String text) {
            this.conversationId = conversationId;
            this.text = text;
        }
    }

    /**
     * Parameters for {@link Chat#encryptForward}.
     *
     * <p>A forward is a new message carrying another message: its full text and entities as
     * {@link #forwardedText} and {@link #forwardedEntities}, and its attachments, each file
     * uploaded again to this conversation, as {@link #attachments}. {@link #text} is an optional
     * comment. Identity and key overrides resolve as for {@link EncryptMessageParams}.
     */
    public static final class EncryptForwardParams {
        /** ID of the conversation the message is forwarded to. */
        public final String conversationId;

        /** The full text of the message being forwarded; empty when it has none. */
        public final String forwardedText;

        /**
         * Rich-text entities of the forwarded message, as offsets into {@link #forwardedText}.
         * Extracted automatically when null; an explicit list overrides extraction, and an empty
         * list sends none.
         */
        public List<EntityDescriptor> forwardedEntities;

        /** Optional comment sent with the forward. */
        public String text;

        /**
         * Rich-text entities of the comment, as offsets into {@link #text}.
         * Extracted automatically when null and {@link #text} is present; an empty list sends none.
         */
        public List<EntityDescriptor> entities;

        /**
         * Optional attachments of the forwarded message, each file uploaded again to this
         * conversation and named by the media hash key that upload started with.
         */
        public List<AttachmentDescriptor> attachments;

        /** User ID of the sender; resolves from the session identity when null. */
        public String senderId;

        /** Version of the sender's signing key; resolves from the session identity when null. */
        public String signingKeyVersion;

        /**
         * Raw 32-byte conversation key; resolves from the key cache when null
         * (set together with {@link #conversationKeyVersion}).
         */
        public byte[] conversationKey;

        /** Version of the conversation key; resolves from the key cache when null. */
        public String conversationKeyVersion;

        /** Whether to send a push notification. Defaults to true. */
        public Boolean shouldNotify;

        /** Time-to-live for disappearing messages in milliseconds. */
        public Long ttlMsec;

        /**
         * Create params with the required fields; all optional fields default to null.
         *
         * @param conversationId ID of the conversation the message is forwarded to.
         * @param forwardedText The full text of the message being forwarded; empty when it has none.
         */
        public EncryptForwardParams(String conversationId, String forwardedText) {
            this.conversationId = conversationId;
            this.forwardedText = forwardedText;
        }
    }

    /**
     * Parameters for {@link Chat#encryptReply}.
     *
     * <p>The preferred form passes the raw signed event being replied to
     * ({@code replyToEvent}) and lets the SDK derive the reply preview from
     * it; the {@code replyTo*} field overrides remain for callers that no
     * longer hold the raw event. Identity and key overrides resolve like
     * {@link EncryptMessageParams}.
     */
    public static final class EncryptReplyParams {
        /** ID of the conversation the reply belongs to. */
        public final String conversationId;

        /** The plaintext reply body. */
        public final String text;

        /**
         * Base64 raw signed event being replied to. The reply preview
         * (sequence id, message id, sender, text, entities, attachments) is
         * derived from it and the raw event is embedded so recipients can
         * validate the preview.
         */
        public final String replyToEvent;

        /**
         * Base64 raw events held for the target message, in any order (original, edits, and
         * any key-change events; extra events are ignored). The SDK classifies them, picking
         * the original and the latest edit by the original's sender. Explicit
         * {@link #replyToEvent}, {@link #replyToEditEvent}, and {@link #replyToCkces} override
         * what {@link #replyToEvents} derives.
         */
        public List<String> replyToEvents;

        /** Base64 raw signed edit event, when the original was edited. */
        public String replyToEditEvent;

        /**
         * Base64 raw key-change events needed to decrypt the original when it
         * was encrypted under a different key version than this reply.
         */
        public List<String> replyToCkces;

        /** User ID of the sender; resolves from the session identity when null. */
        public String senderId;

        /** Version of the sender's signing key; resolves from the session identity when null. */
        public String signingKeyVersion;

        /**
         * Raw 32-byte conversation key; resolves from the key cache when null
         * (set together with {@link #conversationKeyVersion}).
         */
        public byte[] conversationKey;

        /** Version of the conversation key; resolves from the key cache when null. */
        public String conversationKeyVersion;

        /** Sequence ID of the message being replied to; derived from {@link #replyToEvent} when null. */
        public String replyToSequenceId;

        /**
         * Signed message ID of the message being replied to; derived from
         * {@link #replyToEvent} when null. A reply built without
         * {@link #replyToEvent} needs it: recipients treat a v1 reply that
         * names no original as invalid. With {@link #replyToEvent}, one other than
         * the id the event carries fails with a {@link ChatXdkException} of
         * kind {@code INVALID_INPUT}.
         */
        public String replyToMessageId;

        /** User ID of the message's sender, as digits (for the preview); derived from {@link #replyToEvent} when null. */
        public String replyToSenderId;

        /** Text of the message being replied to (for the preview); derived from {@link #replyToEvent} when null. */
        public String replyToText;

        /**
         * Rich-text entities for the reply body. Extracted automatically from {@link #text}
         * when null; an explicit list overrides extraction, and an empty list sends none.
         */
        public List<EntityDescriptor> entities;

        /** Optional attachments for the reply body, as in {@link EncryptMessageParams#attachments}. */
        public List<AttachmentDescriptor> attachments;

        /** Rich-text entities of the quoted message (for the preview); derived from {@link #replyToEvent} when null. */
        public List<EntityDescriptor> replyToEntities;

        /** Attachments of the quoted message (for the preview); derived from {@link #replyToEvent} when null. */
        public List<AttachmentDescriptor> replyToAttachments;

        /**
         * {@code attachment_id} of the one attachment of the original being replied to; null
         * replies to the whole message. Needs {@link #replyToEvent}, and
         * {@link #replyToAttachments} must stay null: the preview quotes only that attachment.
         */
        public String replyToAttachmentId;

        /** Optional quick reply: a request offering options, or a response selecting one. */
        public QuickReply quickReply;

        /** Optional call-to-action buttons (label plus URL) attached to the message. */
        public List<CallToAction> ctas;

        /** Whether to send a push notification. Defaults to true. */
        public Boolean shouldNotify;

        /** Time-to-live for disappearing messages in milliseconds. */
        public Long ttlMsec;

        /**
         * Create params with the required fields; all optional fields default to null.
         *
         * @param conversationId ID of the conversation the reply belongs to.
         * @param text Plaintext reply body to encrypt.
         * @param replyToEvent Base64 raw signed event being replied to. Pass
         *     null or "" only when supplying the {@code replyTo*} fields
         *     directly instead.
         */
        public EncryptReplyParams(String conversationId, String text, String replyToEvent) {
            this.conversationId = conversationId;
            this.text = text;
            this.replyToEvent = replyToEvent == null || replyToEvent.isEmpty() ? null : replyToEvent;
        }

        /** Create params with no single {@code replyToEvent}, e.g. when passing {@link #replyToEvents}. */
        public EncryptReplyParams(String conversationId, String text) {
            this(conversationId, text, null);
        }
    }

    /**
     * Parameters for {@link Chat#encryptAddReaction} and {@link Chat#encryptRemoveReaction}.
     *
     * <p>The preferred form passes the raw event being reacted to
     * ({@code targetEvent}) and lets the SDK derive the conversation id and
     * target sequence id from it; the explicit field overrides remain for
     * callers that no longer hold the raw event. The same instance can be
     * passed to both methods to add and later remove the same reaction.
     */
    public static final class EncryptReactionParams {
        /** Base64 raw event being reacted to; the conversation id and target sequence id are derived from it. */
        public final String targetEvent;

        /** The reaction emoji. */
        public final String emoji;

        /** ID of the conversation the reaction belongs to; derived from {@link #targetEvent} when null. */
        public String conversationId;

        /** Sequence ID of the message being reacted to; derived from {@link #targetEvent} when null. */
        public String targetMessageSequenceId;

        /** User ID of the sender; resolves from the session identity when null. */
        public String senderId;

        /** Version of the sender's signing key; resolves from the session identity when null. */
        public String signingKeyVersion;

        /**
         * Raw 32-byte conversation key; resolves from the key cache when null
         * (set together with {@link #conversationKeyVersion}).
         */
        public byte[] conversationKey;

        /** Version of the conversation key; resolves from the key cache when null. */
        public String conversationKeyVersion;

        /**
         * {@code attachment_id} of the attachment of the target the reaction is for; null reacts
         * to the whole message. Needs {@link #targetEvent}, which the SDK decrypts to check the
         * attachment belongs to it.
         */
        public String targetAttachmentId;

        /**
         * Create params with the required fields; all optional fields default to null.
         *
         * @param targetEvent Base64 raw event being reacted to. Pass null or ""
         *     only when supplying {@link #conversationId} and
         *     {@link #targetMessageSequenceId} directly instead.
         * @param emoji The reaction emoji.
         */
        public EncryptReactionParams(String targetEvent, String emoji) {
            this.targetEvent = targetEvent == null || targetEvent.isEmpty() ? null : targetEvent;
            this.emoji = emoji;
        }
    }

    /**
     * Parameters for {@link Chat#encryptEdit}.
     *
     * <p>The preferred form passes the raw event of the message being edited
     * ({@code targetEvent}) and lets the SDK derive the conversation id, the
     * target sequence id and, for a v1 edit, the target message id from it;
     * the explicit field overrides remain for callers that no longer hold the
     * raw event.
     */
    public static final class EncryptEditParams {
        /**
         * Base64 raw event being edited; the conversation id, the target sequence id and, for a v1
         * edit, the target message id are derived from it.
         */
        public final String targetEvent;

        /** The replacement message text. */
        public final String updatedText;

        /**
         * Rich-text entities for the replacement text. Extracted automatically from
         * {@link #updatedText} when null; an explicit list overrides extraction, and an empty
         * list sends none (clearing any entities the original carried).
         */
        public List<EntityDescriptor> entities;

        /** ID of the conversation the edit belongs to; derived from {@link #targetEvent} when null. */
        public String conversationId;

        /** Sequence ID of the message being edited; derived from {@link #targetEvent} when null. */
        public String targetMessageSequenceId;

        /**
         * Signed message ID of the message being edited; derived from
         * {@link #targetEvent} when null. A v1 edit names the message it
         * edits, so a v1 edit built without {@link #targetEvent} needs it; a
         * v0 edit names none. With {@link #targetEvent}, one other than the id
         * the event carries fails with a {@link ChatXdkException} of kind
         * {@code INVALID_INPUT}.
         */
        public String targetMessageId;

        /** User ID of the sender; resolves from the session identity when null. */
        public String senderId;

        /** Version of the sender's signing key; resolves from the session identity when null. */
        public String signingKeyVersion;

        /**
         * Raw 32-byte conversation key; resolves from the key cache when null
         * (set together with {@link #conversationKeyVersion}).
         */
        public byte[] conversationKey;

        /** Version of the conversation key; resolves from the key cache when null. */
        public String conversationKeyVersion;

        /**
         * Create params with the required fields; all optional fields default to null.
         *
         * @param targetEvent Base64 raw event being edited. Pass null or ""
         *     only when supplying {@link #conversationId},
         *     {@link #targetMessageSequenceId} and, for a v1 edit,
         *     {@link #targetMessageId} directly instead.
         * @param updatedText The replacement message text.
         */
        public EncryptEditParams(String targetEvent, String updatedText) {
            this.targetEvent = targetEvent == null || targetEvent.isEmpty() ? null : targetEvent;
            this.updatedText = updatedText;
        }
    }

    /** Parameters for {@link Chat#prepareConversationKeyChange}. */
    public static final class ConversationKeyChangeParams {
        /**
         * Public keys for every participant the new key is encrypted for. Null or empty takes
         * them from the stored public keys ({@link Chat#addPublicKeys}) of {@link #memberIds}, or,
         * for a one-to-one {@link #conversationId}, of its two users.
         */
        public final List<PublicKeyInput> publicKeys;

        /** User ID of the sender signing the change; resolves from the session identity when null. */
        public String senderId;

        /** Version of the sender's signing key; resolves from the session identity when null. */
        public String signingKeyVersion;

        /** Conversation the change applies to; null derives the one-to-one id. */
        public String conversationId;

        /**
         * User IDs of every participant the new key is encrypted for, the sender included. Read
         * only when {@link #publicKeys} is null or empty, to take each one's key from the stored
         * public keys.
         */
        public List<String> memberIds;

        /**
         * Create params with the participants' public keys; all optional fields default to null.
         *
         * @param publicKeys Public keys for every participant the new key is encrypted for; null
         *     or empty takes them from the stored public keys.
         */
        public ConversationKeyChangeParams(List<PublicKeyInput> publicKeys) {
            this.publicKeys = publicKeys;
        }

        /**
         * Create params without public keys: the call takes them from the stored public keys
         * ({@link Chat#addPublicKeys}) of {@link #memberIds}, or, for a one-to-one
         * {@link #conversationId}, of its two users.
         */
        public ConversationKeyChangeParams() {
            this.publicKeys = null;
        }
    }

    /**
     * Parameters for {@link Chat#prepareGroupMembersChange}. {@link #currentTitle} and
     * {@link #currentDescription} are plaintext: the call encrypts each under the new
     * conversation key it generates. {@link #currentAvatarUrl} is the avatar's media URL,
     * signed as is.
     */
    public static final class GroupMembersChangeParams {
        /**
         * Public keys for the updated roster. Null or empty takes them from the stored public
         * keys ({@link Chat#addPublicKeys}) of {@link #currentMemberIds} and
         * {@link #newMemberIds}.
         */
        public final List<PublicKeyInput> publicKeys;

        /** ID of the group conversation being modified. */
        public final String conversationId;

        /** IDs of the members being added. */
        public final List<String> newMemberIds;

        /** IDs of the current members. */
        public final List<String> currentMemberIds;

        /** IDs of the current admins. */
        public final List<String> currentAdminIds;

        /** IDs of the current pending members. */
        public final List<String> currentPendingMemberIds;

        /** User ID of the sender signing the change; resolves from the session identity when null. */
        public String senderId;

        /** Version of the sender's signing key; resolves from the session identity when null. */
        public String signingKeyVersion;

        /** Current conversation title, as plaintext, if any; the call encrypts it. */
        public String currentTitle;

        /** Current conversation avatar media URL, if any. */
        public String currentAvatarUrl;

        /** Current conversation description, as plaintext, if any; the call encrypts it. */
        public String currentDescription;

        /** Current disappearing-message TTL in milliseconds, if any. */
        public Long currentTtlMsec;

        /** Current screen-capture-blocking state; null means unset. */
        public Boolean currentScreenCaptureBlockingEnabled;

        /**
         * Create params with the roster's public keys; all optional fields default to null.
         *
         * @param publicKeys Public keys for the updated roster; null or empty takes them from
         *     the stored public keys of {@code currentMemberIds} and {@code newMemberIds}.
         * @param conversationId ID of the group conversation being modified.
         * @param newMemberIds IDs of the members being added.
         * @param currentMemberIds IDs of the current members.
         * @param currentAdminIds IDs of the current admins.
         * @param currentPendingMemberIds IDs of the current pending members.
         */
        public GroupMembersChangeParams(
                List<PublicKeyInput> publicKeys,
                String conversationId,
                List<String> newMemberIds,
                List<String> currentMemberIds,
                List<String> currentAdminIds,
                List<String> currentPendingMemberIds) {
            this.publicKeys = publicKeys;
            this.conversationId = conversationId;
            this.newMemberIds = newMemberIds;
            this.currentMemberIds = currentMemberIds;
            this.currentAdminIds = currentAdminIds;
            this.currentPendingMemberIds = currentPendingMemberIds;
        }

        /**
         * Create params without public keys: the call takes them from the stored public keys
         * ({@link Chat#addPublicKeys}) of {@code currentMemberIds} and {@code newMemberIds}.
         *
         * @param conversationId ID of the group conversation being modified.
         * @param newMemberIds IDs of the members being added.
         * @param currentMemberIds IDs of the current members.
         * @param currentAdminIds IDs of the current admins.
         * @param currentPendingMemberIds IDs of the current pending members.
         */
        public GroupMembersChangeParams(
                String conversationId,
                List<String> newMemberIds,
                List<String> currentMemberIds,
                List<String> currentAdminIds,
                List<String> currentPendingMemberIds) {
            this(null, conversationId, newMemberIds, currentMemberIds, currentAdminIds, currentPendingMemberIds);
        }
    }

    /**
     * Parameters for {@link Chat#prepareGroupCreate}. A create sets no avatar; set it
     * afterwards with {@link Chat#prepareGroupAvatarChange}.
     */
    public static final class GroupCreateParams {
        /**
         * Public keys for the new roster. Null or empty takes them from the stored public keys
         * ({@link Chat#addPublicKeys}) of {@link #memberIds} and {@link #adminIds}.
         */
        public final List<PublicKeyInput> publicKeys;

        /** ID of the group conversation being created. */
        public final String conversationId;

        /** IDs of the initial members. */
        public final List<String> memberIds;

        /** IDs of the initial admins. */
        public final List<String> adminIds;

        /** User ID of the sender signing the create; resolves from the session identity when null. */
        public String senderId;

        /** Version of the sender's signing key; resolves from the session identity when null. */
        public String signingKeyVersion;

        /** Group title, as plaintext, if any; the create encrypts it. */
        public String title;

        /** Disappearing-message TTL in milliseconds, if any. */
        public Long ttlMsec;

        /**
         * Create params with the roster's public keys; all optional fields default to null.
         *
         * @param publicKeys Public keys for the new roster; null or empty takes them from the
         *     stored public keys of {@code memberIds} and {@code adminIds}.
         * @param conversationId ID of the group conversation being created.
         * @param memberIds IDs of the initial members.
         * @param adminIds IDs of the initial admins.
         */
        public GroupCreateParams(
                List<PublicKeyInput> publicKeys,
                String conversationId,
                List<String> memberIds,
                List<String> adminIds) {
            this.publicKeys = publicKeys;
            this.conversationId = conversationId;
            this.memberIds = memberIds;
            this.adminIds = adminIds;
        }

        /**
         * Create params without public keys: the call takes them from the stored public keys
         * ({@link Chat#addPublicKeys}) of {@code memberIds} and {@code adminIds}.
         *
         * @param conversationId ID of the group conversation being created.
         * @param memberIds IDs of the initial members.
         * @param adminIds IDs of the initial admins.
         */
        public GroupCreateParams(String conversationId, List<String> memberIds, List<String> adminIds) {
            this(null, conversationId, memberIds, adminIds);
        }
    }

    /** Parameters for {@link Chat#setIdentity}. */
    public static final class SetIdentityParams {
        /** Your user ID (or the app owner's user ID when {@link #clientAppId} is set). */
        public final String userId;

        /** The {@code public_key_version} the X API returned when your keys were registered. */
        public final String signingKeyVersion;

        /** Client application ID. When set, turns on connected-app mode for non-self 1:1 and group sends, actions, and key changes. */
        public String clientAppId;

        /**
         * Create params with user ID and signing key version.
         *
         * @param userId Your user ID.
         * @param signingKeyVersion Your registered {@code public_key_version}.
         */
        public SetIdentityParams(String userId, String signingKeyVersion) {
            this.userId = userId;
            this.signingKeyVersion = signingKeyVersion;
        }

        /**
         * Enable connected-app mode for this session using {@code clientAppId}.
         *
         * @param clientAppId Client application ID of the connected app.
         * @return this params instance for chaining.
         */
        public SetIdentityParams withClientAppId(String clientAppId) {
            this.clientAppId = clientAppId;
            return this;
        }
    }

    /** Parameters for {@link Chat#importKeys}. */
    public static final class ImportKeysParams {
        /** The key blob {@link Chat#exportKeys} returned: 32 or 64 bytes. */
        public final byte[] keys;

        /**
         * The {@code public_key_version} the X API returned when the keys were registered; null
         * leaves the signing-key version unset.
         */
        public String signingKeyVersion;

        /**
         * Create params with the key blob; {@link #signingKeyVersion} defaults to null.
         *
         * @param keys The key blob {@link Chat#exportKeys} returned.
         */
        public ImportKeysParams(byte[] keys) {
            this.keys = keys;
        }

        /**
         * Create params with the key blob and its registered {@code public_key_version}.
         *
         * @param keys The key blob {@link Chat#exportKeys} returned.
         * @param signingKeyVersion The {@code public_key_version} the keys were registered under.
         */
        public ImportKeysParams(byte[] keys, String signingKeyVersion) {
            this.keys = keys;
            this.signingKeyVersion = signingKeyVersion;
        }
    }

    /** Parameters for {@link Chat#decryptEvent}. */
    public static final class DecryptEventParams {
        /** The base64 event, as delivered. */
        public final String eventB64;

        /**
         * Version &#8594; raw 32-byte conversation key, from {@link Chat#decryptEvents} or
         * {@link Chat#extractConversationKeys}. Null for events without message contents, or to
         * take the keys from the opt-in key cache ({@link Chat#setCacheKeys}).
         */
        public final Map<String, byte[]> conversationKeys;

        /**
         * Signing keys to verify the event with; null or empty uses the keys stored via
         * {@link Chat#setSigningKeys} and {@link Chat#addSigningKeys}. The SDK picks the sender's
         * key for the version the event carries.
         */
        public List<SigningKeyEntry> signingKeys;

        /**
         * Create params with the required fields; {@link #signingKeys} defaults to null.
         *
         * @param eventB64 The base64 event, as delivered.
         * @param conversationKeys Version &#8594; raw 32-byte conversation key.
         */
        public DecryptEventParams(String eventB64, Map<String, byte[]> conversationKeys) {
            this.eventB64 = eventB64;
            this.conversationKeys = conversationKeys;
        }

        /**
         * Create params without conversation keys, for events without message contents, or to
         * take the keys from the opt-in key cache.
         *
         * @param eventB64 The base64 event, as delivered.
         */
        public DecryptEventParams(String eventB64) {
            this(eventB64, null);
        }
    }

    /** Parameters for {@link Chat#decryptEvents}. */
    public static final class DecryptEventsParams {
        /**
         * The base64 events, as delivered. Their key changes supply the conversation keys the
         * messages among them are decrypted with.
         */
        public final List<String> events;

        /**
         * Signing keys of all participants; null or empty uses the keys stored via
         * {@link Chat#setSigningKeys} and {@link Chat#addSigningKeys}.
         */
        public List<SigningKeyEntry> signingKeys;

        /**
         * Create params with the required fields; {@link #signingKeys} defaults to null.
         *
         * @param events The base64 events, as delivered.
         */
        public DecryptEventsParams(List<String> events) {
            this.events = events;
        }
    }

    /** Parameters for {@link Chat#encryptFile}. */
    public static final class EncryptFileParams {
        /** The file to encrypt. */
        public final byte[] file;

        /**
         * The {@link SendPayload#eventB64} of the payload that {@link Chat#encryptMessage} or
         * {@link Chat#encryptReply} returned for the message carrying the file.
         */
        public final String eventB64;

        /** The media hash key the file's upload started with, as listed in the message's attachments. */
        public final String mediaHashKey;

        /**
         * The raw 32-byte conversation key the message was encrypted under; with {@link
         * #conversationKeyVersion} null too, it resolves from the key cache, as for {@link
         * EncryptMessageParams}.
         */
        public byte[] conversationKey;

        /** The version of {@link #conversationKey}: the message's key version. */
        public String conversationKeyVersion;

        /**
         * Create params with the required fields; the conversation key pair defaults to the key cache.
         *
         * @param file The file to encrypt.
         * @param eventB64 The {@link SendPayload#eventB64} of the message carrying the file.
         * @param mediaHashKey The media hash key the file's upload started with.
         */
        public EncryptFileParams(byte[] file, String eventB64, String mediaHashKey) {
            this.file = file;
            this.eventB64 = eventB64;
            this.mediaHashKey = mediaHashKey;
        }
    }

    /**
     * Parameters for {@link Chat#fileEncryptor}: those of {@link EncryptFileParams} apart from the
     * file, which is fed to the encryptor.
     */
    public static final class FileEncryptorParams {
        /** The {@link SendPayload#eventB64} of the message carrying the file. */
        public final String eventB64;

        /** The media hash key the file's upload started with, as listed in the message's attachments. */
        public final String mediaHashKey;

        /** The raw 32-byte conversation key the message was encrypted under; null resolves it from the key cache. */
        public byte[] conversationKey;

        /** The version of {@link #conversationKey}: the message's key version. */
        public String conversationKeyVersion;

        /**
         * Create params with the required fields; the conversation key pair defaults to the key cache.
         *
         * @param eventB64 The {@link SendPayload#eventB64} of the message carrying the file.
         * @param mediaHashKey The media hash key the file's upload started with.
         */
        public FileEncryptorParams(String eventB64, String mediaHashKey) {
            this.eventB64 = eventB64;
            this.mediaHashKey = mediaHashKey;
        }
    }

    /** Parameters for {@link Chat#decryptFile}. */
    public static final class DecryptFileParams {
        /** The encrypted file, as downloaded. */
        public final byte[] encrypted;

        /** The base64 event of the message that carries the file, as passed to {@link Chat#decryptEvent}. */
        public final String eventB64;

        /**
         * The conversation's key map, as passed to {@link Chat#decryptEvent}; it must hold the key
         * for the message's version. Null or empty takes the conversation's keys from the opt-in
         * key cache ({@link Chat#setCacheKeys}).
         */
        public final Map<String, byte[]> conversationKeys;

        /**
         * The file's media hash key from the decrypted message: a media attachment, a link card's
         * banner or favicon, or media quoted in its reply preview.
         */
        public final String mediaHashKey;

        /**
         * Create params with the conversation's key map.
         *
         * @param encrypted The encrypted file, as downloaded.
         * @param eventB64 The base64 event of the message that carries the file.
         * @param conversationKeys Version &#8594; raw 32-byte conversation key; null or empty
         *     takes the conversation's keys from the opt-in key cache.
         * @param mediaHashKey The file's media hash key from the decrypted message.
         */
        public DecryptFileParams(
                byte[] encrypted, String eventB64, Map<String, byte[]> conversationKeys, String mediaHashKey) {
            this.encrypted = encrypted;
            this.eventB64 = eventB64;
            this.conversationKeys = conversationKeys;
            this.mediaHashKey = mediaHashKey;
        }

        /**
         * Create params without a key map: the conversation's keys come from the opt-in key
         * cache ({@link Chat#setCacheKeys}).
         *
         * @param encrypted The encrypted file, as downloaded.
         * @param eventB64 The base64 event of the message that carries the file.
         * @param mediaHashKey The file's media hash key from the decrypted message.
         */
        public DecryptFileParams(byte[] encrypted, String eventB64, String mediaHashKey) {
            this(encrypted, eventB64, null, mediaHashKey);
        }
    }

    /**
     * Parameters for {@link Chat#fileDecryptor}: those of {@link DecryptFileParams} apart from the
     * encrypted file, which is fed to the decryptor.
     */
    public static final class FileDecryptorParams {
        /** The base64 event of the message that carries the file, as passed to {@link Chat#decryptEvent}. */
        public final String eventB64;

        /**
         * The conversation's key map, as passed to {@link Chat#decryptEvent}; it must hold the key
         * for the message's version. Null or empty takes the conversation's keys from the opt-in
         * key cache ({@link Chat#setCacheKeys}).
         */
        public final Map<String, byte[]> conversationKeys;

        /**
         * The file's media hash key from the decrypted message: a media attachment, a link card's
         * banner or favicon, or media quoted in its reply preview.
         */
        public final String mediaHashKey;

        /**
         * Create params with the conversation's key map.
         *
         * @param eventB64 The base64 event of the message that carries the file.
         * @param conversationKeys Version &#8594; raw 32-byte conversation key; null or empty
         *     takes the conversation's keys from the opt-in key cache.
         * @param mediaHashKey The file's media hash key from the decrypted message.
         */
        public FileDecryptorParams(String eventB64, Map<String, byte[]> conversationKeys, String mediaHashKey) {
            this.eventB64 = eventB64;
            this.conversationKeys = conversationKeys;
            this.mediaHashKey = mediaHashKey;
        }

        /**
         * Create params without a key map: the conversation's keys come from the opt-in key
         * cache ({@link Chat#setCacheKeys}).
         *
         * @param eventB64 The base64 event of the message that carries the file.
         * @param mediaHashKey The file's media hash key from the decrypted message.
         */
        public FileDecryptorParams(String eventB64, String mediaHashKey) {
            this(eventB64, null, mediaHashKey);
        }
    }

    /**
     * Parameters for {@link Chat#encryptFileWithKey}: a file under a key you already hold rather
     * than a file attached to a message, such as a group's avatar image under the conversation key
     * whose version is signed next to the avatar URL, or an app's own files at rest.
     */
    public static final class EncryptFileWithKeyParams {
        /** The file to encrypt. */
        public final byte[] file;

        /** The raw 32-byte key to encrypt the file under, such as a conversation key. */
        public final byte[] key;

        /**
         * Create params with the required fields.
         *
         * @param file The file to encrypt.
         * @param key The raw 32-byte key to encrypt the file under.
         */
        public EncryptFileWithKeyParams(byte[] file, byte[] key) {
            this.file = file;
            this.key = key;
        }
    }

    /**
     * Parameters for {@link Chat#decryptFileWithKey}: a file encrypted under a key you already
     * hold, such as a group's avatar image under the conversation key for the version its avatar
     * change names.
     */
    public static final class DecryptFileWithKeyParams {
        /** The encrypted file, as downloaded. */
        public final byte[] encrypted;

        /** The raw 32-byte key the file was encrypted under. */
        public final byte[] key;

        /**
         * Create params with the required fields.
         *
         * @param encrypted The encrypted file, as downloaded.
         * @param key The raw 32-byte key the file was encrypted under.
         */
        public DecryptFileWithKeyParams(byte[] encrypted, byte[] key) {
            this.encrypted = encrypted;
            this.key = key;
        }
    }

    /**
     * Parameters for {@link Chat#prepareMessageDelete}.
     *
     * <p>A delete is a signed plaintext event, not an encrypted message, so no
     * conversation key is involved: the result is an action signature the
     * caller submits alongside the delete request.
     */
    public static final class MessageDeleteParams {
        /** ID of the conversation the messages belong to. */
        public final String conversationId;

        /** Sequence IDs of the messages to delete. */
        public final List<String> sequenceIds;

        /** Delete for every participant (true, own messages only) or only from the caller's view (false). */
        public final boolean deleteForAll;

        /** User ID of the sender signing the delete; resolves from the session identity when null. */
        public String senderId;

        /** Version of the sender's signing key; resolves from the session identity when null. */
        public String signingKeyVersion;

        /**
         * Create params with the required fields; all optional fields default to null.
         *
         * @param conversationId ID of the conversation the messages belong to.
         * @param sequenceIds Sequence IDs of the messages to delete.
         * @param deleteForAll Delete for every participant (true, own messages
         *     only) or only from the caller's view (false).
         */
        public MessageDeleteParams(String conversationId, List<String> sequenceIds, boolean deleteForAll) {
            this.conversationId = conversationId;
            this.sequenceIds = sequenceIds;
            this.deleteForAll = deleteForAll;
        }
    }

    /**
     * Parameters for {@link Chat#prepareMarkConversationRead}.
     *
     * <p>A read receipt is a signed plaintext event, not an encrypted message,
     * so no conversation key is involved: the result is an action signature
     * the caller submits alongside the mark-read request.
     */
    public static final class MarkConversationReadParams {
        /** ID of the conversation being marked read. */
        public final String conversationId;

        /** Sequence ID of the newest event read. */
        public final String seenUntilSequenceId;

        /** When the conversation was read, in milliseconds since the Unix epoch; the current time when null. */
        public Long seenAtMsec;

        /** User ID of the sender signing the read receipt; resolves from the session identity when null. */
        public String senderId;

        /** Version of the sender's signing key; resolves from the session identity when null. */
        public String signingKeyVersion;

        /**
         * Create params with the required fields; all optional fields default to null.
         *
         * @param conversationId ID of the conversation being marked read.
         * @param seenUntilSequenceId Sequence ID of the newest event read.
         */
        public MarkConversationReadParams(String conversationId, String seenUntilSequenceId) {
            this.conversationId = conversationId;
            this.seenUntilSequenceId = seenUntilSequenceId;
        }
    }

    /**
     * A screen-capture setting signed by {@link Chat#prepareScreenCapture}.
     *
     * <p>Blocking names are the events X clients sign. Detection names are the
     * events this SDK's verifier reconstructs.
     */
    public enum ScreenCaptureChange {
        BlockingEnabled,
        BlockingDisabled,
        DetectionEnabled,
        DetectionDisabled
    }

    /**
     * Parameters for {@link Chat#prepareGroupMembersRemove}. The call rotates the
     * conversation key for the members who stay.
     */
    public static final class GroupMembersRemoveParams {
        /**
         * Identity public keys of the members who stay, yours included; the new key is encrypted
         * for them, and a member left out can't read what the group sends under it. Null or
         * empty takes them from the stored public keys ({@link Chat#addPublicKeys}) of
         * {@link #remainingMemberIds}.
         */
        public final List<PublicKeyInput> publicKeys;
        /** ID of the group conversation. */
        public final String conversationId;
        /** User IDs being removed. */
        public final List<String> userIds;
        /**
         * User IDs of the members who stay, yours included. Read only when {@link #publicKeys}
         * is null or empty, to take each one's key from the stored public keys.
         */
        public List<String> remainingMemberIds;
        /**
         * The group's current title, re-encrypted under the new conversation key; recipients'
         * decrypt drops the re-encryption rather than show a change. Pass it when the group has
         * one; null leaves it out.
         */
        public String title;
        /**
         * The group's current description, handled as {@link #title} is. Pass it when the group
         * has one; null leaves it out.
         */
        public String description;
        /** User ID of the sender; resolves from the session identity when null. */
        public String senderId;
        /** Version of the sender's signing key; resolves from the session identity when null. */
        public String signingKeyVersion;

        /**
         * Create params with the public keys of the members who stay; all optional fields
         * default to null.
         *
         * @param publicKeys Identity public keys of the members who stay; null or empty takes
         *     them from the stored public keys of {@link #remainingMemberIds}.
         * @param conversationId ID of the group conversation.
         * @param userIds User IDs being removed.
         */
        public GroupMembersRemoveParams(
                List<PublicKeyInput> publicKeys, String conversationId, List<String> userIds) {
            this.publicKeys = publicKeys;
            this.conversationId = conversationId;
            this.userIds = userIds;
        }

        /**
         * Create params without public keys: the call takes them from the stored public keys
         * ({@link Chat#addPublicKeys}) of {@link #remainingMemberIds}.
         *
         * @param conversationId ID of the group conversation.
         * @param userIds User IDs being removed.
         */
        public GroupMembersRemoveParams(String conversationId, List<String> userIds) {
            this(null, conversationId, userIds);
        }
    }

    /** Parameters for {@link Chat#prepareGroupLeave}. Leave does not rotate the key. */
    public static final class GroupLeaveParams {
        public final String conversationId;
        /** User promoted to admin when the sender is the only admin. */
        public String promoteAdminId;
        /** Key version the removal names; its signature doesn't cover it. */
        public String conversationKeyVersion;
        public String senderId;
        public String signingKeyVersion;

        public GroupLeaveParams(String conversationId) {
            this.conversationId = conversationId;
        }
    }

    /**
     * Parameters for {@link Chat#prepareGroupTitleChange}. {@code newTitle} is plaintext: the
     * call encrypts it under the conversation key, {@link #conversationKey} /
     * {@link #conversationKeyVersion} or, both null, the key cache.
     */
    public static final class GroupTitleChangeParams {
        /** ID of the group conversation. */
        public final String conversationId;
        /** The group's new title, as plaintext. */
        public final String newTitle;
        /** User ID of the sender; resolves from the session identity when null. */
        public String senderId;
        /** Version of the sender's signing key; resolves from the session identity when null. */
        public String signingKeyVersion;
        /** Raw 32-byte conversation key; resolves from the key cache when null. */
        public byte[] conversationKey;
        /** Version of the conversation key; resolves from the key cache when null. */
        public String conversationKeyVersion;

        public GroupTitleChangeParams(String conversationId, String newTitle) {
            this.conversationId = conversationId;
            this.newTitle = newTitle;
        }
    }

    /**
     * Parameters for {@link Chat#prepareGroupAvatarChange}. A group's avatar URL is not
     * encrypted: {@code newAvatarUrl} is the media URL of the avatar image, which the app
     * encrypts under the conversation key and uploads first.
     */
    public static final class GroupAvatarChangeParams {
        /** ID of the group conversation. */
        public final String conversationId;
        /** The media URL of the group's new avatar image, signed and sent as is. */
        public final String newAvatarUrl;
        /**
         * Version of the conversation key the avatar image is encrypted under. Null or empty
         * signs the version of the conversation's newest key in the opt-in key cache
         * ({@link Chat#setCacheKeys}).
         */
        public final String conversationKeyVersion;
        /** User ID of the sender; resolves from the session identity when null. */
        public String senderId;
        /** Version of the sender's signing key; resolves from the session identity when null. */
        public String signingKeyVersion;

        /**
         * Create params with the version of the key the avatar image is encrypted under.
         *
         * @param conversationId ID of the group conversation.
         * @param newAvatarUrl The media URL of the group's new avatar image.
         * @param conversationKeyVersion Version of the conversation key the avatar image is
         *     encrypted under; null or empty signs the version of the conversation's newest
         *     cached key.
         */
        public GroupAvatarChangeParams(
                String conversationId, String newAvatarUrl, String conversationKeyVersion) {
            this.conversationId = conversationId;
            this.newAvatarUrl = newAvatarUrl;
            this.conversationKeyVersion = conversationKeyVersion;
        }

        /**
         * Create params without a key version: the call signs the version of the conversation's
         * newest key in the opt-in key cache ({@link Chat#setCacheKeys}).
         *
         * @param conversationId ID of the group conversation.
         * @param newAvatarUrl The media URL of the group's new avatar image.
         */
        public GroupAvatarChangeParams(String conversationId, String newAvatarUrl) {
            this(conversationId, newAvatarUrl, null);
        }
    }

    /**
     * Parameters for {@link Chat#prepareGroupDescriptionChange}. {@code newDescription} is plaintext: the
     * call encrypts it under the conversation key, {@link #conversationKey} /
     * {@link #conversationKeyVersion} or, both null, the key cache.
     */
    public static final class GroupDescriptionChangeParams {
        /** ID of the group conversation. */
        public final String conversationId;
        /** The group's new description, as plaintext. */
        public final String newDescription;
        /** User ID of the sender; resolves from the session identity when null. */
        public String senderId;
        /** Version of the sender's signing key; resolves from the session identity when null. */
        public String signingKeyVersion;
        /** Raw 32-byte conversation key; resolves from the key cache when null. */
        public byte[] conversationKey;
        /** Version of the conversation key; resolves from the key cache when null. */
        public String conversationKeyVersion;

        public GroupDescriptionChangeParams(String conversationId, String newDescription) {
            this.conversationId = conversationId;
            this.newDescription = newDescription;
        }
    }

    /** Parameters for {@link Chat#prepareGroupAdminsAdd}. */
    public static final class GroupAdminsAddParams {
        public final String conversationId;
        public final List<String> userIds;
        public String senderId;
        public String signingKeyVersion;

        public GroupAdminsAddParams(String conversationId, List<String> userIds) {
            this.conversationId = conversationId;
            this.userIds = userIds;
        }
    }

    /** Parameters for {@link Chat#prepareGroupAdminsRemove}. */
    public static final class GroupAdminsRemoveParams {
        public final String conversationId;
        public final List<String> userIds;
        public String senderId;
        public String signingKeyVersion;

        public GroupAdminsRemoveParams(String conversationId, List<String> userIds) {
            this.conversationId = conversationId;
            this.userIds = userIds;
        }
    }

    /** Parameters for {@link Chat#prepareGroupInviteEnable}. A null expiry or affiliate signs {@code null}. */
    public static final class GroupInviteEnableParams {
        public final String conversationId;
        public final String inviteUrl;
        public Long expiresAtMsec;
        public String affiliateId;
        public String senderId;
        public String signingKeyVersion;

        public GroupInviteEnableParams(String conversationId, String inviteUrl) {
            this.conversationId = conversationId;
            this.inviteUrl = inviteUrl;
        }
    }

    /** Parameters for {@link Chat#prepareGroupInviteDisable}. A null {@code disabledBy} uses the sender. */
    public static final class GroupInviteDisableParams {
        public final String conversationId;
        public String disabledBy;
        public String senderId;
        public String signingKeyVersion;

        public GroupInviteDisableParams(String conversationId) {
            this.conversationId = conversationId;
        }
    }

    /** Parameters for {@link Chat#prepareGroupJoinRequest}. A null requester uses the sender; set {@link #token} so {@code requestBody} is ready to POST as is. */
    public static final class GroupJoinRequestParams {
        public final String conversationId;
        public String requestingUserId;
        public String token;
        public String senderId;
        public String signingKeyVersion;

        public GroupJoinRequestParams(String conversationId) {
            this.conversationId = conversationId;
        }
    }

    /** Parameters for {@link Chat#prepareGroupJoinReject}. */
    public static final class GroupJoinRejectParams {
        public final String conversationId;
        public final List<String> userIds;
        public String senderId;
        public String signingKeyVersion;

        public GroupJoinRejectParams(String conversationId, List<String> userIds) {
            this.conversationId = conversationId;
            this.userIds = userIds;
        }
    }

    /** Parameters for {@link Chat#prepareMessageTtlChange}. */
    public static final class MessageTtlChangeParams {
        public final String conversationId;
        public final long ttlMsec;
        public String senderId;
        public String signingKeyVersion;

        public MessageTtlChangeParams(String conversationId, long ttlMsec) {
            this.conversationId = conversationId;
            this.ttlMsec = ttlMsec;
        }
    }

    /** Parameters for {@link Chat#prepareMessageTtlRemove}. */
    public static final class MessageTtlRemoveParams {
        public final String conversationId;
        public String senderId;
        public String signingKeyVersion;

        public MessageTtlRemoveParams(String conversationId) {
            this.conversationId = conversationId;
        }
    }

    /**
     * Parameters for {@link Chat#prepareConversationMute}. {@code muted} true signs a
     * mute, false an unmute. {@code senderId} and {@code signingKeyVersion} are optional
     * overrides: null resolves from the session identity.
     */
    public static final class ConversationMuteParams {
        /** A group id or a one-to-one id, in either {@code A:B} or {@code A-B} form. */
        public final String conversationId;
        public final boolean muted;
        public String senderId;
        public String signingKeyVersion;

        public ConversationMuteParams(String conversationId, boolean muted) {
            this.conversationId = conversationId;
            this.muted = muted;
        }
    }

    /** Parameters for {@link Chat#prepareScreenCapture}. */
    public static final class ScreenCaptureParams {
        public final String conversationId;
        public final ScreenCaptureChange change;
        public String senderId;
        public String signingKeyVersion;

        public ScreenCaptureParams(String conversationId, ScreenCaptureChange change) {
            this.conversationId = conversationId;
            this.change = change;
        }
    }

    /**
     * Parameters for {@link Chat#prepareConversationArchive}. {@code archived} true signs an
     * archive, false an unarchive. {@code senderId} and {@code signingKeyVersion} are optional
     * overrides: null resolves from the session identity.
     */
    public static final class ConversationArchiveParams {
        /** A group id or a one-to-one id, in either {@code A:B} or {@code A-B} form. */
        public final String conversationId;
        public final boolean archived;
        public String senderId;
        public String signingKeyVersion;

        public ConversationArchiveParams(String conversationId, boolean archived) {
            this.conversationId = conversationId;
            this.archived = archived;
        }
    }

    /**
     * Parameters for {@link Chat#prepareConversationDelete}. {@code senderId} and
     * {@code signingKeyVersion} are optional overrides: null resolves from the session identity.
     */
    public static final class ConversationDeleteParams {
        /** A group id or a one-to-one id, in either {@code A:B} or {@code A-B} form. */
        public final String conversationId;
        public String senderId;
        public String signingKeyVersion;

        public ConversationDeleteParams(String conversationId) {
            this.conversationId = conversationId;
        }
    }
}
