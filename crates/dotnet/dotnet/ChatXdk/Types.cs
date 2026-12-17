using System.Collections.Generic;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace ChatXdk
{
    // Registration / public keys

    /// <summary>The user's identity and signing public keys.</summary>
    public sealed class PublicKeys
    {
        [JsonPropertyName("identity")]
        public string Identity { get; init; } = "";

        [JsonPropertyName("signing")]
        public string Signing { get; init; } = "";
    }

    /// <summary>
    /// Registration fields expected by the X API
    /// (<c>POST /2/users/{id}/public_keys</c>).
    /// </summary>
    public sealed class PublicKeyRegistration
    {
        [JsonPropertyName("identity_public_key_signature")]
        public string IdentityPublicKeySignature { get; init; } = "";

        [JsonPropertyName("public_key")]
        public string PublicKey { get; init; } = "";

        [JsonPropertyName("public_key_fingerprint")]
        public string? PublicKeyFingerprint { get; init; }

        [JsonPropertyName("registration_method")]
        public string RegistrationMethod { get; init; } = "";

        [JsonPropertyName("signing_public_key")]
        public string SigningPublicKey { get; init; } = "";

        [JsonPropertyName("signing_public_key_signature")]
        public string? SigningPublicKeySignature { get; init; }
    }

    /// <summary>
    /// Returned by <see cref="Chat.GenerateKeypairs"/>.
    /// POST the <see cref="PublicKey"/> object to the X API to register keys.
    /// </summary>
    public sealed class PublicKeyRegistrationPayload
    {
        [JsonPropertyName("public_key")]
        public PublicKeyRegistration PublicKey { get; init; } = new();
    }

    // Send payload

    /// <summary>Signature metadata for a sent message.</summary>
    public sealed class SignatureInfo
    {
        [JsonPropertyName("public_key_version")]
        public string PublicKeyVersion { get; init; } = "";

        [JsonPropertyName("signature_version")]
        public string SignatureVersion { get; init; } = "";
    }

    /// <summary>
    /// Encrypted message payload ready to POST to the X API.
    /// Returned by all <c>Encrypt*</c> methods.
    /// </summary>
    public sealed class SendPayload
    {
        /// <summary>
        /// Message id (UUID) the SDK generated and embedded in the signed event. Send it
        /// as the message's <c>message_id</c>, keep it to dedup and to anchor replies, and
        /// reuse the same encrypted payload on retries so an id is never minted twice.
        /// </summary>
        [JsonPropertyName("message_id")]
        public string MessageId { get; init; } = "";

        /// <summary>
        /// The outgoing message as a base64 event: what recipients receive, without the
        /// fields the server assigns. Pass it to <see cref="Chat.EncryptFile"/> or
        /// <see cref="Chat.FileEncryptor"/> to encrypt the message's files, or to
        /// <see cref="Chat.DecryptEvent"/> to read the message back.
        /// </summary>
        [JsonPropertyName("event_b64")]
        public string EventB64 { get; init; } = "";

        /// <summary>
        /// Base64-encoded Thrift <c>MessageCreateEvent</c> carrying the encrypted contents:
        /// the send request's <c>encoded_message_create_event</c>.
        /// </summary>
        [JsonPropertyName("encoded_message_create_event")]
        public string EncodedMessageCreateEvent { get; init; } = "";

        /// <summary>Base64-encoded raw r||s signature over the encrypted content.</summary>
        [JsonPropertyName("signature")]
        public string Signature { get; init; } = "";

        /// <summary>
        /// Base64-encoded Thrift <c>MessageEventSignature</c>: the send request's
        /// <c>encoded_message_event_signature</c>.
        /// </summary>
        [JsonPropertyName("encoded_message_event_signature")]
        public string EncodedMessageEventSignature { get; init; } = "";

        /// <summary>Signing key and signature version metadata for this payload.</summary>
        [JsonPropertyName("signature_info")]
        public SignatureInfo SignatureInfo { get; init; } = new();

        /// <summary>Version of the conversation key used to encrypt the content.</summary>
        [JsonPropertyName("conversation_key_version")]
        public string ConversationKeyVersion { get; init; } = "";

        /// <summary>Whether the X API should send a push notification.</summary>
        [JsonPropertyName("should_notify")]
        public bool ShouldNotify { get; init; }

        /// <summary>
        /// Version of the Chat XDK that built this payload.
        /// </summary>
        [JsonPropertyName("xdk_version")]
        public string XdkVersion { get; init; } = "";

        /// <summary>Conversation ID in dash form (<c>A-B</c> for a 1:1, or <c>g…</c> for a group) for the X API URL path.</summary>
        [JsonPropertyName("rest_conversation_id")]
        public string RestConversationId { get; init; } = "";

        /// <summary>Ready-to-POST snake_case JSON request body for <c>POST /2/chat/conversations/{RestConversationId}/messages</c>.</summary>
        [JsonPropertyName("request_body")]
        public JsonElement RequestBody { get; init; }
    }

    // Action signatures (group operations)

    /// <summary>
    /// Signed action authenticating a conversation key change, group change,
    /// message delete, or read receipt, shaped as an entry of a request's
    /// <c>action_signatures</c>: the signature is nested under
    /// <c>message_event_signature</c>.
    /// </summary>
    public sealed class ActionSignature
    {
        [JsonPropertyName("message_id")]
        public string MessageId { get; init; } = "";

        [JsonPropertyName("encoded_message_event_detail")]
        public string EncodedMessageEventDetail { get; init; } = "";

        /// <summary>The signature over the action, with its versions and the signer's signing public key.</summary>
        [JsonPropertyName("message_event_signature")]
        public MessageEventSignature MessageEventSignature { get; init; } = new();
    }

    /// <summary>
    /// Connected-app signature included on a <see cref="MessageEventSignature"/> in connected-app mode.
    /// </summary>
    public sealed class ThirdPartyAppSignature
    {
        /// <summary>Base64 ECDSA signature produced by the connected app owner.</summary>
        [JsonPropertyName("signature")]
        public string Signature { get; init; } = "";

        /// <summary>Key version of the app owner's X Chat public key.</summary>
        [JsonPropertyName("public_key_version")]
        public string PublicKeyVersion { get; init; } = "";

        /// <summary>Signature protocol version.</summary>
        [JsonPropertyName("signature_version")]
        public string SignatureVersion { get; init; } = "";

        /// <summary>Client application ID of the connected app.</summary>
        [JsonPropertyName("client_application_id")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? ClientApplicationId { get; init; }

        /// <summary>User ID of the account that owns the connected app.</summary>
        [JsonPropertyName("owner_user_id")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? OwnerUserId { get; init; }
    }

    /// <summary>A connected-app entry skipped when preparing conversation keys because its fields or keys were invalid.</summary>
    public sealed class SkippedConnectedApp
    {
        /// <summary>Client application ID on the skipped entry (empty if missing).</summary>
        [JsonPropertyName("client_app_id")]
        public string ClientAppId { get; init; } = "";

        /// <summary>Short explanation of why the entry was skipped.</summary>
        [JsonPropertyName("reason")]
        public string Reason { get; init; } = "";
    }

    /// <summary>
    /// The signature of an <see cref="ActionSignature"/>.
    /// For direct user actions, the top-level fields are populated and <see cref="ThirdPartyAppSignature"/>
    /// is null. In connected-app mode, all top-level fields are empty (omitted in <see cref="PreparedAction.RequestBody"/>)
    /// and <see cref="ThirdPartyAppSignature"/> carries the signature.
    /// </summary>
    public sealed class MessageEventSignature
    {
        /// <summary>Base64 signature for this action (empty when <see cref="ThirdPartyAppSignature"/> is set).</summary>
        [JsonPropertyName("signature")]
        public string Signature { get; init; } = "";

        /// <summary>Signature version (empty when <see cref="ThirdPartyAppSignature"/> is set).</summary>
        [JsonPropertyName("signature_version")]
        public string SignatureVersion { get; init; } = "";

        /// <summary>Key version of the signer's public key (empty when <see cref="ThirdPartyAppSignature"/> is set).</summary>
        [JsonPropertyName("public_key_version")]
        public string PublicKeyVersion { get; init; } = "";

        /// <summary>Base64 signing public key of the signer (empty when <see cref="ThirdPartyAppSignature"/> is set).</summary>
        [JsonPropertyName("signing_public_key")]
        public string SigningPublicKey { get; init; } = "";

        /// <summary>Present when prepared in connected-app mode (all top-level signature fields are omitted in RequestBody).</summary>
        [JsonPropertyName("third_party_app_signature")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public ThirdPartyAppSignature? ThirdPartyAppSignature { get; init; }
    }

    /// <summary>
    /// Signed actions for a request that does not rotate a conversation key.
    /// Prefer forwarding <see cref="RequestBody"/> directly using <see cref="RestConversationId"/> in the URL path.
    /// </summary>
    public sealed class PreparedAction
    {
        /// <summary>The signed action, as the request's <c>action_signatures</c> entries.</summary>
        [JsonPropertyName("action_signatures")]
        public List<ActionSignature> ActionSignatures { get; init; } = new();

        /// <summary>Conversation ID in dash form (<c>A-B</c> for a 1:1, or <c>g…</c> for a group) for the X API URL path.</summary>
        [JsonPropertyName("rest_conversation_id")]
        public string RestConversationId { get; init; } = "";

        /// <summary>Ready-to-POST snake_case JSON request body for this action's X API endpoint.</summary>
        [JsonPropertyName("request_body")]
        public JsonElement RequestBody { get; init; }
    }

    /// <summary>
    /// A signed group title or description change.
    /// Prefer forwarding <see cref="RequestBody"/> directly to <c>PUT /2/chat/conversations/{RestConversationId}</c>.
    /// </summary>
    public sealed class PreparedGroupMetadataChange
    {
        /// <summary>Encrypted title or description value (base64).</summary>
        [JsonPropertyName("encrypted_value")]
        public string EncryptedValue { get; init; } = "";

        /// <summary>Conversation key version used to encrypt the value.</summary>
        [JsonPropertyName("conversation_key_version")]
        public string ConversationKeyVersion { get; init; } = "";

        /// <summary>Signed action entries for this change.</summary>
        [JsonPropertyName("action_signatures")]
        public List<ActionSignature> ActionSignatures { get; init; } = new();

        /// <summary>Group conversation ID for the X API URL path.</summary>
        [JsonPropertyName("rest_conversation_id")]
        public string RestConversationId { get; init; } = "";

        /// <summary>Ready-to-POST snake_case JSON request body for <c>PUT /2/chat/conversations/{RestConversationId}</c>.</summary>
        [JsonPropertyName("request_body")]
        public JsonElement RequestBody { get; init; }
    }

    // Key / recipient types

    /// <summary>
    /// One connected-app entry from <c>GET /2/users/{id}/public_keys</c> (<c>connected_apps</c>).
    /// </summary>
    public sealed class ConnectedApp
    {
        /// <summary>The connected app's client application id.</summary>
        [JsonPropertyName("client_app_id")]
        [JsonConverter(typeof(PublicKeyVersionConverter))]
        public string ClientAppId { get; init; } = "";

        /// <summary>The user id of the account that owns the connected app.</summary>
        [JsonPropertyName("owner_id")]
        [JsonConverter(typeof(PublicKeyVersionConverter))]
        public string OwnerId { get; init; } = "";

        /// <summary>The app owner's base64 identity public key.</summary>
        [JsonPropertyName("public_key")]
        public string PublicKey { get; init; } = "";

        /// <summary>The version of the app owner's public key.</summary>
        [JsonPropertyName("public_key_version")]
        [JsonConverter(typeof(PublicKeyVersionConverter))]
        public string PublicKeyVersion { get; init; } = "";

        /// <summary>The app owner's base64 signing public key.</summary>
        [JsonPropertyName("signing_public_key")]
        public string SigningPublicKey { get; init; } = "";

        /// <summary>
        /// The signing key's base64 signature over the identity key, which binds the two.
        /// </summary>
        [JsonPropertyName("identity_public_key_signature")]
        public string IdentityPublicKeySignature { get; init; } = "";
    }

    /// <summary>A signing key entry for <see cref="Chat.DecryptEvent"/> and <see cref="Chat.DecryptEvents"/>.</summary>
    public sealed class SigningKeyEntry
    {
        /// <summary>ID of the user this signing key belongs to.</summary>
        [JsonPropertyName("user_id")]
        public required string UserId { get; init; }

        /// <summary>Version of the user's signing public key as returned by the X API.</summary>
        [JsonPropertyName("public_key_version")]
        public required string PublicKeyVersion { get; init; }

        /// <summary>Base64-encoded signing public key (SEC1 or SPKI).</summary>
        [JsonPropertyName("public_key")]
        public required string PublicKey { get; init; }

        /// <summary>Base64-encoded identity public key (SEC1 or SPKI) for this user.</summary>
        [JsonPropertyName("identity_public_key")]
        public required string IdentityPublicKey { get; init; }

        /// <summary>
        /// Base64-encoded raw r||s signature proving the signing key is bound to the
        /// identity key. Returned by the X API on the public keys response.
        /// </summary>
        [JsonPropertyName("identity_public_key_signature")]
        public required string IdentityPublicKeySignature { get; init; }

        /// <summary>Connected third-party apps authorized for this user.</summary>
        [JsonPropertyName("connected_apps")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public IReadOnlyList<ConnectedApp>? ConnectedApps { get; init; }

        /// <summary>Version of the <c>connected_apps</c> list.</summary>
        [JsonPropertyName("connected_apps_version")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? ConnectedAppsVersion { get; init; }

        /// <summary>
        /// List-level binding signature over <c>connected_apps</c> (store-only; individual apps
        /// are verified via each app's <c>identity_public_key_signature</c>).
        /// </summary>
        [JsonPropertyName("connected_apps_binding_signature")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? ConnectedAppsBindingSignature { get; init; }
    }

    /// <summary>Public key entry for the prepare methods (<see cref="Chat.PrepareConversationKeyChange"/>).</summary>
    public sealed class PublicKeyInput
    {
        [JsonPropertyName("user_id")]
        public required string UserId { get; init; }

        /// <summary>The base64 identity public key (SEC1 or SPKI): the X API's <c>public_key</c>.</summary>
        [JsonPropertyName("identity_public_key")]
        public required string IdentityPublicKey { get; init; }

        /// <summary>The key's version, as the X API returns it.</summary>
        [JsonPropertyName("public_key_version")]
        public required string PublicKeyVersion { get; init; }

        /// <summary>
        /// Connected third-party apps authorized for this user (<c>connected_apps</c>).
        /// When omitted (null), prepare calls use connected apps stored for this user.
        /// </summary>
        [JsonPropertyName("connected_apps")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public IReadOnlyList<ConnectedApp>? ConnectedApps { get; init; }
    }

    /// <summary>
    /// One of a user's public keys, as the X API returns it: an element of the <c>data</c>
    /// array of <c>GET /2/users/{id}/public_keys</c>. That array deserializes into records as
    /// it is, with <c>JsonSerializer.Deserialize&lt;List&lt;PublicKeyRecord&gt;&gt;</c>: a
    /// <c>public_key_version</c> written as a string or as a number is read, <c>connected_apps</c>
    /// metadata is preserved, and the fields the SDK does not use, such as <c>juicebox_config</c>,
    /// are ignored. Pass a user's records to <see cref="Chat.AddPublicKeys"/>, or return them from
    /// <see cref="Chat.ResolvePublicKeys"/>. A record without a key version, an identity key or a
    /// signing key is left out.
    /// </summary>
    public sealed class PublicKeyRecord
    {
        /// <summary>The version of this key.</summary>
        [JsonPropertyName("public_key_version")]
        [JsonConverter(typeof(PublicKeyVersionConverter))]
        public string PublicKeyVersion { get; init; } = "";

        /// <summary>The user's base64 identity public key.</summary>
        [JsonPropertyName("public_key")]
        public string PublicKey { get; init; } = "";

        /// <summary>The user's base64 signing public key.</summary>
        [JsonPropertyName("signing_public_key")]
        public string SigningPublicKey { get; init; } = "";

        /// <summary>
        /// The signing key's base64 signature over the identity key, which binds the two.
        /// </summary>
        [JsonPropertyName("identity_public_key_signature")]
        public string IdentityPublicKeySignature { get; init; } = "";

        /// <summary>Connected third-party apps authorized for this user.</summary>
        [JsonPropertyName("connected_apps")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public IReadOnlyList<ConnectedApp>? ConnectedApps { get; init; }

        /// <summary>Version of the <c>connected_apps</c> list.</summary>
        [JsonPropertyName("connected_apps_version")]
        [JsonConverter(typeof(OptionalPublicKeyVersionConverter))]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? ConnectedAppsVersion { get; init; }

        /// <summary>
        /// List-level binding signature over <c>connected_apps</c> (store-only; individual apps
        /// are verified via each app's <c>identity_public_key_signature</c>).
        /// </summary>
        [JsonPropertyName("connected_apps_binding_signature")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? ConnectedAppsBindingSignature { get; init; }
    }

    internal sealed class OptionalPublicKeyVersionConverter : JsonConverter<string?>
    {
        private static readonly PublicKeyVersionConverter Inner = new();

        public override bool HandleNull => true;

        public override string? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        {
            if (reader.TokenType == JsonTokenType.Null)
                return null;
            var value = Inner.Read(ref reader, typeof(string), options);
            return string.IsNullOrEmpty(value) ? null : value;
        }

        public override void Write(Utf8JsonWriter writer, string? value, JsonSerializerOptions options)
        {
            if (value is null)
                writer.WriteNullValue();
            else
                writer.WriteStringValue(value);
        }
    }

    /// <summary>
    /// Reads a public key version the X API writes as a JSON string or as a whole number, and
    /// writes it as a string. A null, or a number that is not a whole number, reads as empty.
    /// </summary>
    internal sealed class PublicKeyVersionConverter : JsonConverter<string>
    {
        public override bool HandleNull => true;

        public override string Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        {
            switch (reader.TokenType)
            {
                case JsonTokenType.String:
                    return reader.GetString() ?? "";
                case JsonTokenType.Null:
                    return "";
                case JsonTokenType.Number:
                    if (reader.TryGetInt64(out var whole))
                        return whole.ToString(CultureInfo.InvariantCulture);
                    if (reader.TryGetUInt64(out var large))
                        return large.ToString(CultureInfo.InvariantCulture);
                    // A whole number written with a fraction or an exponent, such as 7.0.
                    return reader.TryGetDouble(out var number)
                        && number >= 0 && number < 9.0e15 && Math.Floor(number) == number
                        ? ((ulong)number).ToString(CultureInfo.InvariantCulture)
                        : "";
                default:
                    throw new JsonException("public_key_version must be a string or a number");
            }
        }

        public override void Write(Utf8JsonWriter writer, string value, JsonSerializerOptions options) =>
            writer.WriteStringValue(value);
    }

    /// <summary>
    /// Returned by <see cref="Chat.PrepareConversationKeyChange"/>,
    /// <see cref="Chat.PrepareGroupCreate"/>, <see cref="Chat.PrepareGroupMembersChange"/>, and
    /// <see cref="Chat.PrepareGroupMembersRemove"/>. Carries everything needed to POST the change.
    /// </summary>
    public sealed class PreparedConversationChange
    {
        /// <summary>Conversation id the change applies to (derived for a one-to-one, or the id you passed).</summary>
        [JsonPropertyName("conversation_id")]
        public string ConversationId { get; init; } = "";

        /// <summary>
        /// Raw 32-byte conversation key the call generated. It is secret, so serializing this
        /// object to JSON leaves it out.
        /// </summary>
        [JsonIgnore]
        public byte[] ConversationKey { get; init; } = Array.Empty<byte>();

        // Reads the key from the native result; never written, so the key stays out of the
        // JSON this object serializes to.
        [JsonInclude]
        [JsonPropertyName("conversation_key")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        private byte[]? NativeConversationKey
        {
            get => null;
            init => ConversationKey = value ?? Array.Empty<byte>();
        }

        /// <summary>Version assigned to the conversation key.</summary>
        [JsonPropertyName("conversation_key_version")]
        public string ConversationKeyVersion { get; init; } = "";

        /// <summary>The conversation key encrypted once per participant.</summary>
        [JsonPropertyName("conversation_participant_keys")]
        public List<ConversationParticipantKey> ConversationParticipantKeys { get; init; } = new();

        /// <summary>
        /// The conversation key encrypted once per connected-app owner
        /// (<c>connected_app_conversation_keys</c>), present when any participant has connected apps.
        /// </summary>
        [JsonPropertyName("connected_app_conversation_keys")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public List<ConversationParticipantKey>? ConnectedAppConversationKeys { get; init; }

        /// <summary>Action signatures authenticating the change, ready to POST.</summary>
        [JsonPropertyName("action_signatures")]
        public List<ActionSignature> ActionSignatures { get; init; } = new();

        /// <summary>
        /// Set by <see cref="Chat.PrepareGroupCreate"/> and
        /// <see cref="Chat.PrepareGroupMembersChange"/> when the params carry a title: the
        /// title encrypted under the new conversation key, base64, the <c>group_name</c> a
        /// create request sends and the <c>encrypted_title</c> an add-members request sends;
        /// otherwise null.
        /// </summary>
        [JsonPropertyName("encrypted_title")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? EncryptedTitle { get; init; }

        /// <summary>
        /// Set by <see cref="Chat.PrepareGroupMembersChange"/> when the params carry a
        /// description: the description encrypted under the new conversation key, base64, as
        /// the signed member add carries it; otherwise null.
        /// </summary>
        [JsonPropertyName("encrypted_description")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? EncryptedDescription { get; init; }

        /// <summary>Conversation ID in dash form (<c>A-B</c> for a 1:1, or <c>g…</c> for a group) for the X API URL path.</summary>
        [JsonPropertyName("rest_conversation_id")]
        public string RestConversationId { get; init; } = "";

        /// <summary>Ready-to-POST snake_case JSON request body (includes connected-app keys when present, never the conversation key).</summary>
        [JsonPropertyName("request_body")]
        public JsonElement RequestBody { get; init; }

        /// <summary>Connected-app entries skipped because their fields or keys were invalid.</summary>
        [JsonPropertyName("skipped_connected_apps")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public List<SkippedConnectedApp>? SkippedConnectedApps { get; init; }
    }

    /// <summary>
    /// Conversation keys from <see cref="Chat.ExtractConversationKeys"/> or nested inside
    /// <see cref="DecryptEventsResult"/>: the conversation keys a batch's key changes carry, and
    /// the key version to encrypt with.
    /// <see cref="KeysByConversation"/> and <see cref="LatestVersions"/> are keyed by
    /// conversation id, in the form events carry: a group's <c>g…</c> id, and a one-to-one's
    /// two user ids ordered numerically and colon-separated. <see cref="Keys"/> and
    /// <see cref="LatestVersion"/> hold the same without the conversation id, for a batch whose
    /// events all belong to one conversation.
    /// </summary>
    public sealed class ConversationKeyBundle
    {
        /// <summary>
        /// Version string → raw 32-byte conversation key, over every conversation of the batch.
        /// A version that key changes of more than one conversation carry is left out, because a
        /// lookup by version alone cannot say which conversation's key it wants: read
        /// <see cref="KeysByConversation"/>.
        /// </summary>
        public Dictionary<string, byte[]> Keys { get; init; } = new();

        /// <summary>
        /// Conversation id → version string → raw 32-byte conversation key: each key under the
        /// conversation of the key change that carries it, so two conversations' keys at one
        /// version stay apart.
        /// </summary>
        public Dictionary<string, Dictionary<string, byte[]>> KeysByConversation { get; init; } = new();

        /// <summary>
        /// The version to encrypt with, when every event of the batch belongs to one
        /// conversation: that conversation's entry in <see cref="LatestVersions"/>,
        /// <see langword="null"/> when it has none. <see langword="null"/> for a batch whose
        /// events belong to more than one conversation, where one version cannot name each
        /// conversation's key: read <see cref="LatestVersions"/>.
        /// </summary>
        public string? LatestVersion { get; init; }

        /// <summary>
        /// Conversation id → the version to encrypt with there. From
        /// <see cref="Chat.DecryptEvents"/>, the newest version whose key change verified; a
        /// conversation without one has no entry. From
        /// <see cref="Chat.ExtractConversationKeys"/>, which checks no signature, each
        /// conversation's highest version in the batch.
        /// </summary>
        public Dictionary<string, string> LatestVersions { get; init; } = new();
    }

    /// <summary>Width and height from <see cref="ChatXdkUtilities.DetectImageDimensions"/>.</summary>
    public sealed class ImageDimensions
    {
        [JsonPropertyName("width")]
        public uint Width { get; init; }

        [JsonPropertyName("height")]
        public uint Height { get; init; }
    }

    /// <summary>One event <see cref="Chat.DecryptEvents"/> decrypted, of any event type.</summary>
    public sealed class DecryptedEvent
    {
        /// <summary>The decrypted event JSON (<c>type</c>, …).</summary>
        public JsonElement Event { get; init; }

        /// <summary>Original webhook base64 payload when present.</summary>
        public string? OriginalB64 { get; init; }
    }

    /// <summary>Why a key change's signature did not verify.</summary>
    public enum UnverifiedKeyChangeReason
    {
        /// <summary>
        /// None of the signing keys the call verified with is the sender's at the key version the
        /// signature names: pass that user's public keys as signing keys and decrypt again.
        /// </summary>
        MissingSigningKey,
        /// <summary>
        /// The sender's signing key at that key version was among the signing keys, but its
        /// identity binding does not verify, so the call left it out: it is in
        /// <see cref="DecryptEventsResult.RejectedSigningKeys"/>. Fetching the same entry again
        /// changes nothing.
        /// </summary>
        RejectedSigningKey,
        /// <summary>The signature does not verify against the sender's signing key.</summary>
        InvalidSignature,
        /// <summary>
        /// The key change carries no signature, or one this SDK cannot check: an unsupported
        /// signature version, or one below the first whose payload a recipient can rebuild.
        /// </summary>
        Unverifiable,
    }

    /// <summary>
    /// A key change in a <see cref="Chat.DecryptEvents"/> batch whose key this identity
    /// decrypted but whose signature did not verify.
    /// </summary>
    public sealed class UnverifiedKeyChange
    {
        /// <summary>Why its signature did not verify.</summary>
        public UnverifiedKeyChangeReason Reason { get; init; }

        /// <summary>
        /// Whether its key was left out of <see cref="DecryptEventsResult.ConversationKeys"/>,
        /// so the messages of its conversation under that key version did not decrypt. A key
        /// that was kept decrypts messages but never becomes the version to encrypt with.
        /// </summary>
        public bool KeyDropped { get; init; }

        /// <summary>The conversation the key change belongs to.</summary>
        public string? ConversationId { get; init; }

        /// <summary>The conversation key version the key change carries.</summary>
        public string ConversationKeyVersion { get; init; } = "";

        /// <summary>The user who signed the key change: the member who made it.</summary>
        public string? SenderId { get; init; }

        /// <summary>The version of that user's signing key the signature names.</summary>
        public string? PublicKeyVersion { get; init; }
    }

    /// <summary>
    /// Why this identity could not decrypt the conversation key a key change carries.
    /// </summary>
    public enum UndecryptableKeyChangeReason
    {
        /// <summary>No identity key is loaded: load or unlock the keys, then decrypt again.</summary>
        Locked,
        /// <summary>
        /// The key change holds no key for this chat's user, the user
        /// <see cref="Chat.SetIdentity"/> names; without a session identity, it holds no key at
        /// all. The user was not a member when the key change was made.
        /// </summary>
        NotARecipient,
        /// <summary>
        /// The key change holds keys for this chat's user, or for some user when no session
        /// identity names one, but none at this chat's key version: it was made for another
        /// registration of the user's keys. Check the key version given to
        /// <see cref="Chat.SetIdentity"/> or <see cref="Chat.ImportKeys"/>.
        /// </summary>
        OtherKeyVersion,
        /// <summary>
        /// A key the key change holds for this chat's key version does not decrypt under the
        /// loaded identity key: the loaded private key is not the one registered at that
        /// version.
        /// </summary>
        DecryptionFailed,
    }

    /// <summary>
    /// A key change in a <see cref="Chat.DecryptEvents"/> batch whose conversation key this
    /// identity could not decrypt.
    /// </summary>
    public sealed class UndecryptableKeyChange
    {
        /// <summary>Why its key could not be decrypted.</summary>
        public UndecryptableKeyChangeReason Reason { get; init; }

        /// <summary>The conversation the key change belongs to.</summary>
        public string? ConversationId { get; init; }

        /// <summary>The conversation key version the key change carries.</summary>
        public string ConversationKeyVersion { get; init; } = "";

        /// <summary>The user who made the key change.</summary>
        public string? SenderId { get; init; }
    }

    /// <summary>
    /// A signing key a <see cref="Chat.DecryptEvents"/> call left out of verification because
    /// its identity binding does not verify:
    /// <see cref="SigningKeyEntry.IdentityPublicKeySignature"/> is not the signing key's
    /// signature over <see cref="SigningKeyEntry.IdentityPublicKey"/>.
    /// </summary>
    public sealed class RejectedSigningKey
    {
        /// <summary>The entry's <see cref="SigningKeyEntry.UserId"/>.</summary>
        public string UserId { get; init; } = "";

        /// <summary>The entry's <see cref="SigningKeyEntry.PublicKeyVersion"/>.</summary>
        public string PublicKeyVersion { get; init; } = "";
    }

    /// <summary>
    /// A signing key a <see cref="Chat.DecryptEvents"/> call did not have: an event's
    /// signature names it, and it was not among the signing keys the call verified with. Fetch
    /// the user's public keys (<c>GET /2/users/{id}/public_keys</c>), add them with
    /// <see cref="Chat.AddPublicKeys"/>, and decrypt again.
    /// </summary>
    public sealed class MissingSigningKey
    {
        /// <summary>The user who sent the event, whose signing key it is.</summary>
        public string UserId { get; init; } = "";

        /// <summary>The version of that user's key the signature names.</summary>
        public string PublicKeyVersion { get; init; } = "";
    }

    /// <summary>
    /// Result of <see cref="Chat.DecryptEvents"/>. <see cref="Errors"/>,
    /// <see cref="UnverifiedKeyChanges"/>, <see cref="UndecryptableKeyChanges"/> and
    /// <see cref="MissingSigningKeys"/> are keyed by an event's index in the batch, as a string,
    /// and <see cref="RejectedSigningKeys"/> by a signing key's index, as a string. Each is
    /// empty when it has nothing to report.
    /// </summary>
    public sealed class DecryptEventsResult
    {
        /// <summary>The events that decrypted, in batch order, of every event type.</summary>
        public IReadOnlyList<DecryptedEvent> Events { get; init; } = Array.Empty<DecryptedEvent>();

        /// <summary>Extracted keys and <see cref="ConversationKeyBundle.LatestVersion"/>.</summary>
        public ConversationKeyBundle ConversationKeys { get; init; } = new();

        /// <summary>
        /// String indices into the input batch, with their errors, for the events left out of
        /// <see cref="Events"/>: one that failed, or one decrypt drops, such as a member
        /// removal's title or description re-encrypted under the new key.
        /// </summary>
        public Dictionary<string, string> Errors { get; init; } = new();

        /// <summary>
        /// String indices into the input batch, with their key changes, for the key changes
        /// whose signature did not verify: why, and whether its key was dropped.
        /// </summary>
        public Dictionary<string, UnverifiedKeyChange> UnverifiedKeyChanges { get; init; } = new();

        /// <summary>
        /// String indices into the input batch, with their key changes, for the key changes
        /// whose conversation key this identity could not decrypt: why. Such a key change gives
        /// the batch no key, so the messages of its conversation under its key version did not
        /// decrypt.
        /// </summary>
        public Dictionary<string, UndecryptableKeyChange> UndecryptableKeyChanges { get; init; } = new();

        /// <summary>
        /// String indices into the signing keys the call verified with
        /// (<see cref="DecryptEventsParams.SigningKeys"/>, or the stored ones when it was given
        /// none), with their signing keys, for the ones it left out because their identity
        /// binding does not verify. An event signed with such a key does not verify.
        /// </summary>
        public Dictionary<string, RejectedSigningKey> RejectedSigningKeys { get; init; } = new();

        /// <summary>
        /// String indices into the input batch, with the signing key each event names, for the
        /// events, of any signed type, whose sender's signing key at that version was not among
        /// the signing keys the call verified with. Such an event is in <see cref="Errors"/>,
        /// or in <see cref="Events"/> unverified after
        /// <see cref="Chat.SetRejectUnverified"/>(false). A key change listed here is also in
        /// <see cref="UnverifiedKeyChanges"/> when this identity decrypted its key.
        /// <see cref="Chat.MissingPublicKeys"/> reads the users to fetch keys for from this map.
        /// </summary>
        public Dictionary<string, MissingSigningKey> MissingSigningKeys { get; init; } = new();
    }

    /// <summary>One conversation key record.</summary>
    public sealed class ConversationKeyRecord
    {
        [JsonPropertyName("key_version")]
        [JsonConverter(typeof(PublicKeyVersionConverter))]
        public string KeyVersion { get; init; } = "";

        [JsonPropertyName("conversation_id")]
        public string ConversationId { get; init; } = "";

        [JsonPropertyName("encoded_event")]
        public string EncodedEvent { get; init; } = "";
    }

    /// <summary>Send problem passed to <see cref="Chat.RecoverSend"/> / <see cref="Chat.RecoverSendAsync"/>.</summary>
    public enum SendProblem
    {
        ConversationKeyOutOfDate,
        RecipientKeyChanged,
    }

    /// <summary>Action returned by <see cref="Chat.RecoverSend"/> / <see cref="Chat.RecoverSendAsync"/>.</summary>
    public enum SendRecoveryAction
    {
        Reencrypt,
        RotateKey,
    }

    /// <summary>Parameters for <see cref="Chat.RecoverSend"/> and <see cref="Chat.RecoverSendAsync"/>.</summary>
    public sealed class RecoverSendParams
    {
        public RecoverSendParams(string conversationId, SendProblem problem)
        {
            ConversationId = conversationId;
            Problem = problem;
        }

        public string ConversationId { get; }
        public SendProblem Problem { get; }
        public IReadOnlyList<string>? MemberIds { get; init; }
        public IReadOnlyList<ConversationKeyRecord>? ConversationKeys { get; init; }
        public IReadOnlyDictionary<string, IReadOnlyList<PublicKeyRecord>>? PublicKeys { get; init; }
        public string? SenderId { get; init; }
        public string? SigningKeyVersion { get; init; }
    }

    /// <summary>Result of <see cref="Chat.RecoverSend"/> and <see cref="Chat.RecoverSendAsync"/>.</summary>
    public sealed class SendRecovery
    {
        public SendRecoveryAction Action { get; init; }
        public string ConversationKeyVersion { get; init; } = "";
        public PreparedConversationChange? KeyChange { get; init; }
    }

    /// <summary>
    /// A group title or description as a received group change carries it: the <c>title</c>
    /// of a <c>Created</c> change, the <c>new_title</c> of a <c>TitleChanged</c> one and the
    /// <c>new_description</c> of a <c>DescriptionChanged</c> one. A value converts from the
    /// decrypted event JSON with <c>element.Deserialize&lt;GroupText&gt;()</c>. <see cref="Kind"/>
    /// <c>"Text"</c> carries <see cref="Text"/>: the value decrypted, or the plaintext an event
    /// that names no key version carries. <see cref="Kind"/> <c>"Unavailable"</c> carries
    /// <see cref="Raw"/>: a value the SDK could not decrypt, as the event carries it. 0.5.x
    /// apps sent titles as plaintext while naming a key version, so show <see cref="Raw"/>
    /// when a title isn't decryptable. A member removal re-encrypts the title and description
    /// under the new key; those re-encryptions aren't changes, and decrypt drops them.
    /// </summary>
    public sealed class GroupText
    {
        /// <summary><c>"Text"</c> or <c>"Unavailable"</c>.</summary>
        [JsonPropertyName("kind")]
        public string Kind { get; init; } = "";

        /// <summary>The decrypted or plaintext value, for <c>"Text"</c>.</summary>
        [JsonPropertyName("text")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? Text { get; init; }

        /// <summary>The value as the event carries it, for <c>"Unavailable"</c>.</summary>
        [JsonPropertyName("raw")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? Raw { get; init; }
    }

    /// <summary>
    /// One participant's copy of a conversation key, encrypted to their identity key: an entry
    /// of the X API's <c>conversation_participant_keys</c>. A prepared change carries these for
    /// its request, and a received key change carries them in its decrypted JSON.
    /// </summary>
    public sealed class ConversationParticipantKey
    {
        [JsonPropertyName("user_id")]
        public string UserId { get; init; } = "";

        [JsonPropertyName("encrypted_conversation_key")]
        public string EncryptedConversationKey { get; init; } = "";

        [JsonPropertyName("public_key_version")]
        public string PublicKeyVersion { get; init; } = "";
    }

    // Encryption parameter types

    /// <summary>
    /// Rich-text entity (URL, mention, hashtag, etc.) descriptor.
    /// <see cref="Start"/> and <see cref="End"/> are a non-empty half-open range <c>[Start, End)</c>
    /// of UTF-16 code units in the text — the same indexing .NET <see cref="string"/> uses
    /// (<c>IndexOf</c>, <c>Length</c>) — so <c>0 &lt;= Start &lt; End &lt;= text.Length</c> and
    /// neither offset may split a UTF-16 surrogate pair; other offsets fail the call with a
    /// <see cref="ChatXdkException"/> of kind <see cref="ChatXdkErrorKind.InvalidInput"/>.
    /// </summary>
    public sealed class EntityDescriptor
    {
        /// <summary>
        /// Describe an entity of <paramref name="entityType"/> spanning UTF-16 code units
        /// <paramref name="start"/> (inclusive) to <paramref name="end"/> (exclusive) of the message text.
        /// </summary>
        public EntityDescriptor(int start, int end, string entityType)
        {
            Compat.ThrowIfNull(entityType);
            Start = start;
            End = end;
            EntityType = entityType;
        }

        /// <summary>UTF-16 code-unit offset into the text where the entity begins (inclusive).</summary>
        public int Start { get; }
        /// <summary>UTF-16 code-unit offset into the text where the entity ends (exclusive).</summary>
        public int End { get; }
        /// <summary>
        /// One of: "url", "mention", "hashtag", "cashtag", "email", "address", "phone_number".
        /// Any other value, an empty one included, fails the call with a
        /// <see cref="ChatXdkException"/> of kind <see cref="ChatXdkErrorKind.InvalidInput"/>.
        /// </summary>
        public string EntityType { get; }
    }

    /// <summary>
    /// Attachment descriptor, created by <see cref="Media"/>, <see cref="UrlCard"/> or
    /// <see cref="Post"/>.
    /// </summary>
    public sealed class AttachmentDescriptor
    {
        private AttachmentDescriptor(string attachmentType) => AttachmentType = attachmentType;

        /// <summary>Attachment kind: one of "media", "url", or "post".</summary>
        [JsonPropertyName("attachment_type")]
        public string AttachmentType { get; }

        // Media fields: set on "media" attachments, null on the others. Nullable so that a
        // media attachment's width, height and size are sent even when 0.
        /// <summary>Hash key identifying the uploaded media blob.</summary>
        [JsonPropertyName("media_hash_key")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? MediaHashKey { get; private init; }

        /// <summary>Media width in pixels.</summary>
        [JsonPropertyName("width")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public long? Width { get; private init; }

        /// <summary>Media height in pixels.</summary>
        [JsonPropertyName("height")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public long? Height { get; private init; }

        /// <summary>Size of the encrypted media file in bytes: <c>EncryptedFileSize</c> of its size.</summary>
        [JsonPropertyName("filesize_bytes")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public long? FilesizeBytes { get; private init; }

        /// <summary>Original filename of the media.</summary>
        [JsonPropertyName("filename")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? Filename { get; private init; }

        /// <summary>1=image, 2=gif, 3=video, 4=audio, 5=file, 6=svg.</summary>
        [JsonPropertyName("media_type")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public int? MediaType { get; private init; }

        /// <summary>Duration of audio/video media in milliseconds.</summary>
        [JsonPropertyName("duration_millis")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public long? DurationMillis { get; private init; }

        /// <summary>
        /// Base64 SHA-256 of the media file's plaintext bytes, which recipients can check the
        /// decrypted file against. The message carries and signs it, and the message is built
        /// before its files are encrypted, so the caller hashes the file. One that is not the
        /// base64 of 32 bytes fails the send with a <see cref="ChatXdkException"/> of kind
        /// <see cref="ChatXdkErrorKind.InvalidInput"/>.
        /// </summary>
        [JsonPropertyName("plaintext_sha256")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? PlaintextSha256 { get; private init; }

        // URL fields
        /// <summary>Target URL for a "url" card attachment.</summary>
        [JsonPropertyName("url")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? Url { get; private init; }

        /// <summary>Display title shown for the URL card.</summary>
        [JsonPropertyName("display_title")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? DisplayTitle { get; private init; }

        /// <summary>Encrypted banner (preview) image for the URL card.</summary>
        [JsonPropertyName("banner_image")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public UrlAttachmentImageDescriptor? BannerImage { get; private init; }

        /// <summary>Encrypted favicon image for the URL card.</summary>
        [JsonPropertyName("favicon_image")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public UrlAttachmentImageDescriptor? FaviconImage { get; private init; }

        // Post fields
        /// <summary>Numeric rest ID of the referenced post/tweet.</summary>
        [JsonPropertyName("rest_id")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? RestId { get; private init; }

        /// <summary>Canonical URL of the referenced post/tweet.</summary>
        [JsonPropertyName("post_url")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? PostUrl { get; private init; }

        // Factory methods

        /// <summary>
        /// Create a media attachment. An empty <paramref name="filename"/>, a
        /// <paramref name="filesizeBytes"/> of 0 or less, or a negative <paramref name="width"/>
        /// or <paramref name="height"/> fails the send with a <see cref="ChatXdkException"/> of
        /// kind <see cref="ChatXdkErrorKind.InvalidInput"/>.
        /// </summary>
        public static AttachmentDescriptor Media(
            string mediaHashKey,
            long width,
            long height,
            long filesizeBytes,
            string filename,
            int? mediaType = null,
            long? durationMillis = null) =>
            Media(mediaHashKey, width, height, filesizeBytes, filename, mediaType, durationMillis, null);

        /// <summary>
        /// Create a media attachment that carries the base64 SHA-256 of the file's plaintext
        /// bytes, and is otherwise the attachment the seven-argument overload creates. A
        /// <paramref name="plaintextSha256"/> that is not the base64 of 32 bytes
        /// fails the send with a <see cref="ChatXdkException"/> of kind
        /// <see cref="ChatXdkErrorKind.InvalidInput"/>.
        /// </summary>
        public static AttachmentDescriptor Media(
            string mediaHashKey,
            long width,
            long height,
            long filesizeBytes,
            string filename,
            int? mediaType,
            long? durationMillis,
            string? plaintextSha256)
        {
            Compat.ThrowIfNull(mediaHashKey);
            Compat.ThrowIfNull(filename);
            return new("media")
            {
                MediaHashKey = mediaHashKey,
                Width = width,
                Height = height,
                FilesizeBytes = filesizeBytes,
                Filename = filename,
                MediaType = mediaType,
                DurationMillis = durationMillis,
                PlaintextSha256 = plaintextSha256,
            };
        }

        /// <summary>
        /// Create a URL card attachment. Supplying <paramref name="displayTitle"/> and
        /// <paramref name="bannerImage"/> makes receiving clients render a full clickable
        /// preview card: start the image's upload to the conversation's media store,
        /// reference the media hash key it returns, then encrypt the image with
        /// <see cref="Chat.EncryptFile"/> and the message's <see cref="SendPayload.EventB64"/>
        /// and finish the upload. An empty <paramref name="url"/> fails the send with a
        /// <see cref="ChatXdkException"/> of kind <see cref="ChatXdkErrorKind.InvalidInput"/>.
        /// </summary>
        public static AttachmentDescriptor UrlCard(
            string url,
            string? displayTitle = null,
            UrlAttachmentImageDescriptor? bannerImage = null,
            UrlAttachmentImageDescriptor? faviconImage = null)
        {
            Compat.ThrowIfNull(url);
            return new("url")
            {
                Url = url,
                DisplayTitle = displayTitle,
                BannerImage = bannerImage,
                FaviconImage = faviconImage,
            };
        }

        /// <summary>
        /// Create a post/tweet attachment from its <paramref name="restId"/>, its
        /// <paramref name="postUrl"/>, or both; one with neither fails the send with a
        /// <see cref="ChatXdkException"/> of kind <see cref="ChatXdkErrorKind.InvalidInput"/>.
        /// </summary>
        public static AttachmentDescriptor Post(string? restId = null, string? postUrl = null) => new("post")
        {
            RestId = restId,
            PostUrl = postUrl,
        };
    }

    /// <summary>
    /// An encrypted preview image (banner or favicon) referenced by a URL card
    /// attachment via its media hash key.
    /// <para>
    /// Receiving clients' shared ingest discards the whole preview image when its
    /// <see cref="FilesizeBytes"/> or <see cref="Filename"/> is missing on the wire, so a
    /// send fails with a <see cref="ChatXdkException"/> of kind
    /// <see cref="ChatXdkErrorKind.InvalidInput"/> when either is empty or not above 0.
    /// </para>
    /// </summary>
    public sealed class UrlAttachmentImageDescriptor
    {
        /// <summary>
        /// Describe the image whose upload started with <paramref name="mediaHashKey"/>:
        /// <paramref name="filesizeBytes"/> is the encrypted image's size,
        /// <c>EncryptedFileSize</c> of the image's size, and <paramref name="filename"/> its
        /// original name.
        /// </summary>
        public UrlAttachmentImageDescriptor(string mediaHashKey, long filesizeBytes, string filename)
        {
            Compat.ThrowIfNull(mediaHashKey);
            Compat.ThrowIfNull(filename);
            MediaHashKey = mediaHashKey;
            FilesizeBytes = filesizeBytes;
            Filename = filename;
        }

        /// <summary>Media hash key the image's upload started with.</summary>
        [JsonPropertyName("media_hash_key")]
        public string MediaHashKey { get; }

        /// <summary>Size of the encrypted image in bytes: <c>EncryptedFileSize</c> of the image's size.</summary>
        [JsonPropertyName("filesize_bytes")]
        public long FilesizeBytes { get; }

        /// <summary>Original filename of the image.</summary>
        [JsonPropertyName("filename")]
        public string Filename { get; }

        /// <summary>Image width in pixels; a negative one fails the send.</summary>
        [JsonPropertyName("width")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public long? Width { get; init; }

        /// <summary>Image height in pixels; a negative one fails the send.</summary>
        [JsonPropertyName("height")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public long? Height { get; init; }
    }

    /// <summary>
    /// A quick reply carried by a text message: set exactly one of
    /// <see cref="Request"/> (offering selectable options) or
    /// <see cref="Response"/> (selecting one). The JSON shape matches the
    /// <c>quick_reply</c> of decrypted text content, so a received value
    /// deserializes with <c>JsonSerializer.Deserialize&lt;QuickReply&gt;</c>
    /// and can be sent back unchanged.
    /// </summary>
    public sealed class QuickReply
    {
        [JsonPropertyName("request")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public QuickReplyRequest? Request { get; init; }

        [JsonPropertyName("response")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public QuickReplyResponse? Response { get; init; }
    }

    /// <summary>A quick-reply request offering a set of selectable options.</summary>
    public sealed class QuickReplyRequest
    {
        [JsonPropertyName("options")]
        public QuickReplyOptionsRequest Options { get; init; } = new();
    }

    /// <summary>A quick-reply response selecting a previously offered option.</summary>
    public sealed class QuickReplyResponse
    {
        [JsonPropertyName("options")]
        public QuickReplyOptionsResponse Options { get; init; } = new();
    }

    /// <summary>The options offered by a quick-reply request.</summary>
    public sealed class QuickReplyOptionsRequest
    {
        [JsonPropertyName("id")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? Id { get; init; }

        [JsonPropertyName("options")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public IReadOnlyList<QuickReplyOption>? Options { get; init; }
    }

    /// <summary>The option selected in a quick-reply response.</summary>
    public sealed class QuickReplyOptionsResponse
    {
        [JsonPropertyName("request_id")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? RequestId { get; init; }

        [JsonPropertyName("metadata")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? Metadata { get; init; }

        [JsonPropertyName("selected_option_id")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? SelectedOptionId { get; init; }
    }

    /// <summary>A single selectable quick-reply option.</summary>
    public sealed class QuickReplyOption
    {
        [JsonPropertyName("id")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? Id { get; init; }

        [JsonPropertyName("label")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? Label { get; init; }

        [JsonPropertyName("metadata")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? Metadata { get; init; }

        [JsonPropertyName("description")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? Description { get; init; }
    }

    /// <summary>
    /// A call-to-action button (label plus URL) attached to a text message. The JSON shape matches
    /// the <c>ctas</c> entries of decrypted text content, so a received value deserializes with
    /// <c>JsonSerializer.Deserialize&lt;CallToAction&gt;</c> and can be sent back unchanged.
    /// </summary>
    public sealed class CallToAction
    {
        [JsonPropertyName("label")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? Label { get; init; }

        [JsonPropertyName("url")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? Url { get; init; }

        public CallToAction() { }

        public CallToAction(string label, string url)
        {
            Label = label;
            Url = url;
        }
    }

    /// <summary>
    /// Parameters for <see cref="Chat.EncryptMessage"/>.
    /// The constructor takes the required fields; identity and key overrides
    /// (<see cref="SenderId"/>/<see cref="SigningKeyVersion"/> and
    /// <see cref="ConversationKey"/>/<see cref="ConversationKeyVersion"/>) are
    /// optional and resolve from the session identity
    /// (<see cref="Chat.SetIdentity"/>) and the opt-in key cache
    /// (<see cref="Chat.SetCacheKeys"/>) when null.
    /// </summary>
    public sealed class EncryptMessageParams
    {
        /// <summary>Create params with the required fields; all optional fields default to null.</summary>
        /// <param name="conversationId">ID of the conversation the message belongs to.</param>
        /// <param name="text">Plaintext message body to encrypt.</param>
        public EncryptMessageParams(string conversationId, string text)
        {
            ConversationId = conversationId;
            Text = text;
        }

        /// <summary>ID of the conversation the message belongs to.</summary>
        public string ConversationId { get; }
        /// <summary>Plaintext message body to encrypt.</summary>
        public string Text { get; }
        /// <summary>User ID of the sender; resolves from the session identity when null.</summary>
        public string? SenderId { get; init; }
        /// <summary>Version of the sender's signing key; resolves from the session identity when null.</summary>
        public string? SigningKeyVersion { get; init; }
        /// <summary>
        /// Raw 32-byte conversation key; resolves from the key cache when null
        /// (set together with <see cref="ConversationKeyVersion"/>).
        /// </summary>
        public byte[]? ConversationKey { get; init; }
        /// <summary>Version of the conversation key; resolves from the key cache when null.</summary>
        public string? ConversationKeyVersion { get; init; }
        /// <summary>
        /// Rich-text entities (URLs, mentions, hashtags, cashtags, emails) to embed.
        /// Extracted automatically from <see cref="Text"/> when null; an explicit list
        /// overrides extraction, and an empty list sends none.
        /// </summary>
        public IReadOnlyList<EntityDescriptor>? Entities { get; init; }
        /// <summary>
        /// Optional attachments: posts, links, and files (media, and link-card images). Each
        /// file names the media hash key its upload started with; encrypt the files afterwards
        /// with <see cref="Chat.EncryptFile"/> or <see cref="Chat.FileEncryptor"/>. Upload each
        /// file for one message only: reusing another message's uploads can give this message
        /// that message's id.
        /// </summary>
        public IReadOnlyList<AttachmentDescriptor>? Attachments { get; init; }
        /// <summary>Optional quick reply: a request offering options, or a response selecting one.</summary>
        public QuickReply? QuickReply { get; init; }
        /// <summary>Optional call-to-action buttons (label plus URL) attached to the message.</summary>
        public IReadOnlyList<CallToAction>? Ctas { get; init; }
        /// <summary>Whether to send a push notification. Defaults to true.</summary>
        public bool? ShouldNotify { get; init; }
        /// <summary>Time-to-live for disappearing messages in milliseconds.</summary>
        public long? TtlMsec { get; init; }
    }

    /// <summary>
    /// Parameters for <see cref="Chat.EncryptForward"/>.
    /// A forward is a new message carrying another message: its full text and entities as
    /// <see cref="ForwardedText"/> and <see cref="ForwardedEntities"/>, and its attachments,
    /// each file uploaded again to this conversation, as <see cref="Attachments"/>.
    /// <see cref="Text"/> is an optional comment. Identity and key overrides resolve as for
    /// <see cref="EncryptMessageParams"/>.
    /// </summary>
    public sealed class EncryptForwardParams
    {
        /// <summary>Create params with the required fields; all optional fields default to null.</summary>
        /// <param name="conversationId">ID of the conversation the message is forwarded to.</param>
        /// <param name="forwardedText">The full text of the message being forwarded; empty when it has none.</param>
        public EncryptForwardParams(string conversationId, string forwardedText)
        {
            ConversationId = conversationId;
            ForwardedText = forwardedText;
        }

        /// <summary>ID of the conversation the message is forwarded to.</summary>
        public string ConversationId { get; }
        /// <summary>The full text of the message being forwarded; empty when it has none.</summary>
        public string ForwardedText { get; }
        /// <summary>
        /// Rich-text entities of the forwarded message, as offsets into <see cref="ForwardedText"/>.
        /// Extracted automatically when null; an explicit list overrides extraction, and an empty list sends none.
        /// </summary>
        public IReadOnlyList<EntityDescriptor>? ForwardedEntities { get; init; }
        /// <summary>Optional comment sent with the forward.</summary>
        public string? Text { get; init; }
        /// <summary>
        /// Rich-text entities of the comment, as offsets into <see cref="Text"/>.
        /// Extracted automatically when null and <see cref="Text"/> is present; an empty list sends none.
        /// </summary>
        public IReadOnlyList<EntityDescriptor>? Entities { get; init; }
        /// <summary>
        /// Optional attachments of the forwarded message, each file uploaded again to this
        /// conversation and named by the media hash key that upload started with.
        /// </summary>
        public IReadOnlyList<AttachmentDescriptor>? Attachments { get; init; }
        /// <summary>User ID of the sender; resolves from the session identity when null.</summary>
        public string? SenderId { get; init; }
        /// <summary>Version of the sender's signing key; resolves from the session identity when null.</summary>
        public string? SigningKeyVersion { get; init; }
        /// <summary>
        /// Raw 32-byte conversation key; resolves from the key cache when null
        /// (set together with <see cref="ConversationKeyVersion"/>).
        /// </summary>
        public byte[]? ConversationKey { get; init; }
        /// <summary>Version of the conversation key; resolves from the key cache when null.</summary>
        public string? ConversationKeyVersion { get; init; }
        /// <summary>Whether to send a push notification. Defaults to true.</summary>
        public bool? ShouldNotify { get; init; }
        /// <summary>Time-to-live for disappearing messages in milliseconds.</summary>
        public long? TtlMsec { get; init; }
    }

    /// <summary>
    /// Parameters for <see cref="Chat.EncryptReply"/>.
    /// The preferred form passes the raw signed event being replied to
    /// (<see cref="ReplyToEvent"/>) and lets the SDK derive the reply preview
    /// from it; the <c>ReplyTo*</c> field overrides remain for callers that no
    /// longer hold the raw event. Identity and key overrides resolve like
    /// <see cref="EncryptMessageParams"/>.
    /// </summary>
    public sealed class EncryptReplyParams
    {
        /// <summary>Create params with the required fields; all optional fields default to null.</summary>
        /// <param name="conversationId">ID of the conversation the reply belongs to.</param>
        /// <param name="text">Plaintext reply body to encrypt.</param>
        /// <param name="replyToEvent">
        /// Base64 raw signed event being replied to. Omit or pass null/"" when
        /// supplying <see cref="ReplyToEvents"/> or the <c>ReplyTo*</c> fields directly.
        /// </param>
        public EncryptReplyParams(string conversationId, string text, string? replyToEvent = null)
        {
            ConversationId = conversationId;
            Text = text;
            ReplyToEvent = string.IsNullOrEmpty(replyToEvent) ? null : replyToEvent;
        }

        /// <summary>ID of the conversation the reply belongs to.</summary>
        public string ConversationId { get; }
        /// <summary>Plaintext reply body to encrypt.</summary>
        public string Text { get; }
        /// <summary>
        /// Base64 raw signed event being replied to. The reply preview
        /// (sequence id, message id, sender, text, entities, attachments) is
        /// derived from it and the raw event is embedded so recipients can
        /// validate the preview.
        /// </summary>
        public string? ReplyToEvent { get; }
        /// <summary>
        /// Base64 raw events held for the target message, in any order (original,
        /// edits, and any key-change events; extra events are ignored). The SDK
        /// classifies them, picking the original and the latest edit by the
        /// original's sender. Explicit <see cref="ReplyToEvent"/>,
        /// <see cref="ReplyToEditEvent"/>, and <see cref="ReplyToCkces"/> override
        /// what <see cref="ReplyToEvents"/> derives.
        /// </summary>
        public IReadOnlyList<string>? ReplyToEvents { get; init; }
        /// <summary>Base64 raw signed edit event, when the original was edited.</summary>
        public string? ReplyToEditEvent { get; init; }
        /// <summary>
        /// Base64 raw key-change events needed to decrypt the original when it
        /// was encrypted under a different key version than this reply.
        /// </summary>
        public IReadOnlyList<string>? ReplyToCkces { get; init; }
        /// <summary>User ID of the sender; resolves from the session identity when null.</summary>
        public string? SenderId { get; init; }
        /// <summary>Version of the sender's signing key; resolves from the session identity when null.</summary>
        public string? SigningKeyVersion { get; init; }
        /// <summary>
        /// Raw 32-byte conversation key; resolves from the key cache when null
        /// (set together with <see cref="ConversationKeyVersion"/>).
        /// </summary>
        public byte[]? ConversationKey { get; init; }
        /// <summary>Version of the conversation key; resolves from the key cache when null.</summary>
        public string? ConversationKeyVersion { get; init; }
        /// <summary>Sequence ID of the message being replied to; derived from <see cref="ReplyToEvent"/> when null.</summary>
        public string? ReplyToSequenceId { get; init; }
        /// <summary>
        /// Signed message ID of the message being replied to; derived from
        /// <see cref="ReplyToEvent"/> when null. A reply built without
        /// <see cref="ReplyToEvent"/> needs it: recipients treat a v1 reply that
        /// names no original as invalid. With <see cref="ReplyToEvent"/>, one other
        /// than the id the event carries fails with a <see cref="ChatXdkException"/>
        /// of kind <see cref="ChatXdkErrorKind.InvalidInput"/>.
        /// </summary>
        public string? ReplyToMessageId { get; init; }
        /// <summary>User ID of the message's sender, as digits (for the preview); derived from <see cref="ReplyToEvent"/> when null.</summary>
        public string? ReplyToSenderId { get; init; }
        /// <summary>Text of the message being replied to (for the preview); derived from <see cref="ReplyToEvent"/> when null.</summary>
        public string? ReplyToText { get; init; }
        /// <summary>
        /// Rich-text entities in the reply text. Extracted automatically from
        /// <see cref="Text"/> when null; an explicit list overrides extraction,
        /// and an empty list sends none.
        /// </summary>
        public IReadOnlyList<EntityDescriptor>? Entities { get; init; }
        /// <summary>Optional attachments on the reply, as in <see cref="EncryptMessageParams.Attachments"/>.</summary>
        public IReadOnlyList<AttachmentDescriptor>? Attachments { get; init; }
        /// <summary>Rich-text entities of the quoted message (for the preview); derived from <see cref="ReplyToEvent"/> when null.</summary>
        public IReadOnlyList<EntityDescriptor>? ReplyToEntities { get; init; }
        /// <summary>Attachments of the quoted message (for the preview); derived from <see cref="ReplyToEvent"/> when null.</summary>
        public IReadOnlyList<AttachmentDescriptor>? ReplyToAttachments { get; init; }
        /// <summary>
        /// <c>attachment_id</c> of the one attachment of the original being replied to; null replies
        /// to the whole message. Needs <see cref="ReplyToEvent"/>, and <see cref="ReplyToAttachments"/>
        /// must stay null: the preview quotes only that attachment.
        /// </summary>
        public string? ReplyToAttachmentId { get; init; }
        /// <summary>Optional quick reply: a request offering options, or a response selecting one.</summary>
        public QuickReply? QuickReply { get; init; }
        /// <summary>Optional call-to-action buttons (label plus URL) attached to the message.</summary>
        public IReadOnlyList<CallToAction>? Ctas { get; init; }
        /// <summary>Whether to send a push notification. Defaults to true.</summary>
        public bool? ShouldNotify { get; init; }
        /// <summary>Time-to-live for disappearing messages in milliseconds.</summary>
        public long? TtlMsec { get; init; }
    }

    /// <summary>
    /// Parameters for <see cref="Chat.EncryptAddReaction"/> and <see cref="Chat.EncryptRemoveReaction"/>.
    /// The preferred form passes the raw event being reacted to
    /// (<see cref="TargetEvent"/>) and lets the SDK derive the conversation id
    /// and target sequence id from it; the explicit field overrides remain for
    /// callers that no longer hold the raw event. The same instance can be
    /// passed to both methods to add and later remove the same reaction.
    /// </summary>
    public sealed class EncryptReactionParams
    {
        /// <summary>Create params with the required fields; all optional fields default to null.</summary>
        /// <param name="targetEvent">
        /// Base64 raw event being reacted to. Pass null or "" only when supplying
        /// <see cref="ConversationId"/> and <see cref="TargetMessageSequenceId"/> directly instead.
        /// </param>
        /// <param name="emoji">The reaction emoji.</param>
        public EncryptReactionParams(string? targetEvent, string emoji)
        {
            TargetEvent = string.IsNullOrEmpty(targetEvent) ? null : targetEvent;
            Emoji = emoji;
        }

        /// <summary>Base64 raw event being reacted to; the conversation id and target sequence id are derived from it.</summary>
        public string? TargetEvent { get; }
        /// <summary>The reaction emoji.</summary>
        public string Emoji { get; }
        /// <summary>ID of the conversation the reaction belongs to; derived from <see cref="TargetEvent"/> when null.</summary>
        public string? ConversationId { get; init; }
        /// <summary>Sequence ID of the message being reacted to; derived from <see cref="TargetEvent"/> when null.</summary>
        public string? TargetMessageSequenceId { get; init; }
        /// <summary>User ID of the sender; resolves from the session identity when null.</summary>
        public string? SenderId { get; init; }
        /// <summary>Version of the sender's signing key; resolves from the session identity when null.</summary>
        public string? SigningKeyVersion { get; init; }
        /// <summary>
        /// Raw 32-byte conversation key; resolves from the key cache when null
        /// (set together with <see cref="ConversationKeyVersion"/>).
        /// </summary>
        public byte[]? ConversationKey { get; init; }
        /// <summary>Version of the conversation key; resolves from the key cache when null.</summary>
        public string? ConversationKeyVersion { get; init; }
        /// <summary>
        /// <c>attachment_id</c> of the attachment of the target the reaction is for; null reacts to the
        /// whole message. Needs <see cref="TargetEvent"/>, which the SDK decrypts to check the
        /// attachment belongs to it.
        /// </summary>
        public string? TargetAttachmentId { get; init; }
    }

    /// <summary>
    /// Parameters for <see cref="Chat.EncryptEdit"/>.
    /// The preferred form passes the raw event of the message being edited
    /// (<see cref="TargetEvent"/>) and lets the SDK derive the conversation id,
    /// the target sequence id and, for a v1 edit, the target message id from
    /// it; the explicit field overrides remain for callers that no longer hold
    /// the raw event.
    /// </summary>
    public sealed class EncryptEditParams
    {
        /// <summary>Create params with the required fields; all optional fields default to null.</summary>
        /// <param name="targetEvent">
        /// Base64 raw event being edited. Pass null or "" only when supplying
        /// <see cref="ConversationId"/>, <see cref="TargetMessageSequenceId"/> and, for a v1 edit,
        /// <see cref="TargetMessageId"/> directly instead.
        /// </param>
        /// <param name="updatedText">The replacement message text.</param>
        public EncryptEditParams(string? targetEvent, string updatedText)
        {
            TargetEvent = string.IsNullOrEmpty(targetEvent) ? null : targetEvent;
            UpdatedText = updatedText;
        }

        /// <summary>
        /// Base64 raw event being edited; the conversation id, the target sequence id and, for a
        /// v1 edit, the target message id are derived from it.
        /// </summary>
        public string? TargetEvent { get; }
        /// <summary>The replacement message text.</summary>
        public string UpdatedText { get; }
        /// <summary>
        /// Rich-text entities for the replacement text. Extracted automatically
        /// from <see cref="UpdatedText"/> when null; an explicit list overrides
        /// extraction, and an empty list sends none (clearing any entities the
        /// original carried).
        /// </summary>
        public IReadOnlyList<EntityDescriptor>? Entities { get; init; }
        /// <summary>ID of the conversation the edit belongs to; derived from <see cref="TargetEvent"/> when null.</summary>
        public string? ConversationId { get; init; }
        /// <summary>Sequence ID of the message being edited; derived from <see cref="TargetEvent"/> when null.</summary>
        public string? TargetMessageSequenceId { get; init; }
        /// <summary>
        /// Signed message ID of the message being edited; derived from
        /// <see cref="TargetEvent"/> when null. A v1 edit names the message it
        /// edits, so a v1 edit built without <see cref="TargetEvent"/> needs it;
        /// a v0 edit names none. With <see cref="TargetEvent"/>, one other than
        /// the id the event carries fails with a <see cref="ChatXdkException"/> of
        /// kind <see cref="ChatXdkErrorKind.InvalidInput"/>.
        /// </summary>
        public string? TargetMessageId { get; init; }
        /// <summary>User ID of the sender; resolves from the session identity when null.</summary>
        public string? SenderId { get; init; }
        /// <summary>Version of the sender's signing key; resolves from the session identity when null.</summary>
        public string? SigningKeyVersion { get; init; }
        /// <summary>
        /// Raw 32-byte conversation key; resolves from the key cache when null
        /// (set together with <see cref="ConversationKeyVersion"/>).
        /// </summary>
        public byte[]? ConversationKey { get; init; }
        /// <summary>Version of the conversation key; resolves from the key cache when null.</summary>
        public string? ConversationKeyVersion { get; init; }
    }

    /// <summary>
    /// Parameters for <see cref="Chat.PrepareConversationKeyChange"/>. The new key is encrypted
    /// for the participants of <see cref="PublicKeys"/>. With none passed, the call reads the
    /// stored public keys (<see cref="Chat.AddPublicKeys"/>) of <see cref="MemberIds"/>, or of
    /// the two users of a one-to-one <see cref="ConversationId"/>, and fails when one of them
    /// has none stored. <see cref="Chat.PrepareConversationKeyChangeAsync"/> fetches the ones
    /// not stored through <see cref="Chat.ResolvePublicKeys"/> first.
    /// </summary>
    public sealed class ConversationKeyChangeParams
    {
        /// <summary>
        /// Create params that pass no public keys: name the participants with
        /// <see cref="MemberIds"/>, or a one-to-one conversation with
        /// <see cref="ConversationId"/>.
        /// </summary>
        public ConversationKeyChangeParams()
            : this(null)
        {
        }

        /// <summary>Create params with the participants' public keys; all optional fields default to null.</summary>
        /// <param name="publicKeys">
        /// Public keys for every participant the new key is encrypted for; null or empty to
        /// read the stored ones.
        /// </param>
        public ConversationKeyChangeParams(IReadOnlyList<PublicKeyInput>? publicKeys)
        {
            PublicKeys = publicKeys ?? Array.Empty<PublicKeyInput>();
        }

        /// <summary>
        /// Public keys for every participant the new key is encrypted for; empty when none
        /// were passed, and the stored ones are read.
        /// </summary>
        public IReadOnlyList<PublicKeyInput> PublicKeys { get; }
        /// <summary>
        /// User IDs of every participant the new key is encrypted for, yours included. Read
        /// when <see cref="PublicKeys"/> is empty; a group key rotation names its members here.
        /// </summary>
        public IReadOnlyList<string>? MemberIds { get; init; }
        /// <summary>User ID of the sender signing the change; resolves from the session identity when null.</summary>
        public string? SenderId { get; init; }
        /// <summary>Version of the sender's signing key; resolves from the session identity when null.</summary>
        public string? SigningKeyVersion { get; init; }
        /// <summary>
        /// Conversation the change applies to; null derives the one-to-one id. With
        /// <see cref="PublicKeys"/> empty and no <see cref="MemberIds"/>, a one-to-one id, or
        /// the other user's id, names the two participants.
        /// </summary>
        public string? ConversationId { get; init; }
    }

    /// <summary>
    /// Parameters for <see cref="Chat.PrepareGroupMembersChange"/>. <see cref="CurrentTitle"/>
    /// and <see cref="CurrentDescription"/> are plaintext: the call encrypts each under the new
    /// conversation key it generates. <see cref="CurrentAvatarUrl"/> is the avatar's media URL,
    /// signed as is. With no <see cref="PublicKeys"/> passed, the call reads the stored public
    /// keys (<see cref="Chat.AddPublicKeys"/>) of <see cref="CurrentMemberIds"/> and
    /// <see cref="NewMemberIds"/>, and fails when one of them has none stored.
    /// <see cref="Chat.PrepareGroupMembersChangeAsync"/> fetches the ones not stored through
    /// <see cref="Chat.ResolvePublicKeys"/> first.
    /// </summary>
    public sealed class GroupMembersChangeParams
    {
        /// <summary>
        /// Create params that pass no public keys: the call reads the stored ones of
        /// <paramref name="currentMemberIds"/> and <paramref name="newMemberIds"/>.
        /// </summary>
        /// <param name="conversationId">ID of the group conversation being modified.</param>
        /// <param name="newMemberIds">IDs of the members being added.</param>
        /// <param name="currentMemberIds">Current member IDs before the add.</param>
        /// <param name="currentAdminIds">Current admin IDs.</param>
        /// <param name="currentPendingMemberIds">Current pending (invited) member IDs.</param>
        public GroupMembersChangeParams(
            string conversationId,
            IReadOnlyList<string> newMemberIds,
            IReadOnlyList<string> currentMemberIds,
            IReadOnlyList<string> currentAdminIds,
            IReadOnlyList<string> currentPendingMemberIds)
            : this(null, conversationId, newMemberIds, currentMemberIds, currentAdminIds, currentPendingMemberIds)
        {
        }

        /// <summary>Create params with the required fields; all optional fields default to null.</summary>
        /// <param name="publicKeys">
        /// Public keys for the updated roster; null or empty to read the stored ones.
        /// </param>
        /// <param name="conversationId">ID of the group conversation being modified.</param>
        /// <param name="newMemberIds">IDs of the members being added.</param>
        /// <param name="currentMemberIds">Current member IDs before the add.</param>
        /// <param name="currentAdminIds">Current admin IDs.</param>
        /// <param name="currentPendingMemberIds">Current pending (invited) member IDs.</param>
        public GroupMembersChangeParams(
            IReadOnlyList<PublicKeyInput>? publicKeys,
            string conversationId,
            IReadOnlyList<string> newMemberIds,
            IReadOnlyList<string> currentMemberIds,
            IReadOnlyList<string> currentAdminIds,
            IReadOnlyList<string> currentPendingMemberIds)
        {
            PublicKeys = publicKeys ?? Array.Empty<PublicKeyInput>();
            ConversationId = conversationId;
            NewMemberIds = newMemberIds;
            CurrentMemberIds = currentMemberIds;
            CurrentAdminIds = currentAdminIds;
            CurrentPendingMemberIds = currentPendingMemberIds;
        }

        /// <summary>
        /// Public keys for the updated roster; empty when none were passed, and the stored
        /// ones are read.
        /// </summary>
        public IReadOnlyList<PublicKeyInput> PublicKeys { get; }
        /// <summary>ID of the group conversation being modified.</summary>
        public string ConversationId { get; }
        /// <summary>IDs of the members being added.</summary>
        public IReadOnlyList<string> NewMemberIds { get; }
        /// <summary>Current member IDs before the add.</summary>
        public IReadOnlyList<string> CurrentMemberIds { get; }
        /// <summary>Current admin IDs.</summary>
        public IReadOnlyList<string> CurrentAdminIds { get; }
        /// <summary>Current pending (invited) member IDs.</summary>
        public IReadOnlyList<string> CurrentPendingMemberIds { get; }
        /// <summary>User ID of the sender signing the change; resolves from the session identity when null.</summary>
        public string? SenderId { get; init; }
        /// <summary>Version of the sender's signing key; resolves from the session identity when null.</summary>
        public string? SigningKeyVersion { get; init; }
        /// <summary>Current group title, as plaintext, if set; the call encrypts it.</summary>
        public string? CurrentTitle { get; init; }
        /// <summary>Current group avatar media URL, if set.</summary>
        public string? CurrentAvatarUrl { get; init; }
        /// <summary>Current group description, as plaintext, if set; the call encrypts it.</summary>
        public string? CurrentDescription { get; init; }
        /// <summary>Current disappearing-message TTL in milliseconds, if set.</summary>
        public long? CurrentTtlMsec { get; init; }
        /// <summary>Current screen-capture-blocking state, if set.</summary>
        public bool? CurrentScreenCaptureBlockingEnabled { get; init; }
    }

    /// <summary>
    /// Parameters for <see cref="Chat.PrepareGroupCreate"/>. A create sets no avatar; set it
    /// afterwards with <see cref="Chat.PrepareGroupAvatarChange"/>. With no
    /// <see cref="PublicKeys"/> passed, the call reads the stored public keys
    /// (<see cref="Chat.AddPublicKeys"/>) of <see cref="MemberIds"/> and
    /// <see cref="AdminIds"/>, and fails when one of them has none stored.
    /// <see cref="Chat.PrepareGroupCreateAsync"/> fetches the ones not stored through
    /// <see cref="Chat.ResolvePublicKeys"/> first.
    /// </summary>
    public sealed class GroupCreateParams
    {
        /// <summary>
        /// Create params that pass no public keys: the call reads the stored ones of
        /// <paramref name="memberIds"/> and <paramref name="adminIds"/>.
        /// </summary>
        /// <param name="conversationId">ID of the group conversation being created.</param>
        /// <param name="memberIds">IDs of the initial members.</param>
        /// <param name="adminIds">IDs of the initial admins.</param>
        public GroupCreateParams(
            string conversationId,
            IReadOnlyList<string> memberIds,
            IReadOnlyList<string> adminIds)
            : this(null, conversationId, memberIds, adminIds)
        {
        }

        /// <summary>Create params with the required fields; all optional fields default to null.</summary>
        /// <param name="publicKeys">
        /// Public keys for the new roster; null or empty to read the stored ones.
        /// </param>
        /// <param name="conversationId">ID of the group conversation being created.</param>
        /// <param name="memberIds">IDs of the initial members.</param>
        /// <param name="adminIds">IDs of the initial admins.</param>
        public GroupCreateParams(
            IReadOnlyList<PublicKeyInput>? publicKeys,
            string conversationId,
            IReadOnlyList<string> memberIds,
            IReadOnlyList<string> adminIds)
        {
            PublicKeys = publicKeys ?? Array.Empty<PublicKeyInput>();
            ConversationId = conversationId;
            MemberIds = memberIds;
            AdminIds = adminIds;
        }

        /// <summary>
        /// Public keys for the new roster; empty when none were passed, and the stored ones
        /// are read.
        /// </summary>
        public IReadOnlyList<PublicKeyInput> PublicKeys { get; }
        /// <summary>ID of the group conversation being created.</summary>
        public string ConversationId { get; }
        /// <summary>IDs of the initial members.</summary>
        public IReadOnlyList<string> MemberIds { get; }
        /// <summary>IDs of the initial admins.</summary>
        public IReadOnlyList<string> AdminIds { get; }
        /// <summary>User ID of the sender signing the create; resolves from the session identity when null.</summary>
        public string? SenderId { get; init; }
        /// <summary>Version of the sender's signing key; resolves from the session identity when null.</summary>
        public string? SigningKeyVersion { get; init; }
        /// <summary>Group title, as plaintext, if set; the create encrypts it.</summary>
        public string? Title { get; init; }
        /// <summary>Disappearing-message TTL in milliseconds, if set.</summary>
        public long? TtlMsec { get; init; }
    }

    /// <summary>Parameters for <see cref="Chat.SetIdentity"/>.</summary>
    public sealed class SetIdentityParams
    {
        /// <summary>Create params with user ID and signing key version.</summary>
        /// <param name="userId">Your user ID (or the app owner's user ID when <see cref="ClientAppId"/> is set).</param>
        /// <param name="signingKeyVersion">
        /// The <c>public_key_version</c> the X API returned when your keys were registered.
        /// </param>
        public SetIdentityParams(string userId, string signingKeyVersion)
        {
            UserId = userId;
            SigningKeyVersion = signingKeyVersion;
        }

        /// <summary>Your user ID (or the app owner's user ID in connected-app mode).</summary>
        public string UserId { get; }
        /// <summary>The <c>public_key_version</c> the X API returned when your keys were registered.</summary>
        public string SigningKeyVersion { get; }
        /// <summary>Client application ID. When set, turns on connected-app mode for non-self 1:1 and group sends, actions, and key changes.</summary>
        public string? ClientAppId { get; init; }
    }

    /// <summary>Parameters for <see cref="Chat.ImportKeys"/>.</summary>
    public sealed class ImportKeysParams
    {
        /// <summary>Create params with the key blob; <see cref="SigningKeyVersion"/> defaults to null.</summary>
        /// <param name="keys">The key blob <see cref="Chat.ExportKeys"/> returned.</param>
        public ImportKeysParams(byte[] keys)
        {
            Keys = keys;
        }

        /// <summary>The key blob <see cref="Chat.ExportKeys"/> returned: 32 or 64 bytes.</summary>
        public byte[] Keys { get; }
        /// <summary>
        /// The <c>public_key_version</c> the X API returned when the keys were registered; null
        /// leaves the signing-key version unset.
        /// </summary>
        public string? SigningKeyVersion { get; init; }
    }

    /// <summary>Parameters for <see cref="Chat.DecryptEvent"/>.</summary>
    public sealed class DecryptEventParams
    {
        /// <summary>Create params with the required fields; <see cref="SigningKeys"/> defaults to null.</summary>
        /// <param name="eventB64">The base64 event, as delivered.</param>
        /// <param name="conversationKeys">
        /// Version → raw 32-byte conversation key, from <see cref="Chat.DecryptEvents"/> or
        /// <see cref="Chat.ExtractConversationKeys"/>. Leave it null for events without message
        /// contents, or to take the keys from the opt-in key cache (<see cref="Chat.SetCacheKeys"/>).
        /// </param>
        public DecryptEventParams(string eventB64, IReadOnlyDictionary<string, byte[]>? conversationKeys = null)
        {
            EventB64 = eventB64;
            ConversationKeys = conversationKeys;
        }

        /// <summary>The base64 event, as delivered.</summary>
        public string EventB64 { get; }
        /// <summary>Version → raw 32-byte conversation key; null when none were passed.</summary>
        public IReadOnlyDictionary<string, byte[]>? ConversationKeys { get; }
        /// <summary>
        /// Signing keys to verify the event with; null or empty uses the keys stored via
        /// <see cref="Chat.SetSigningKeys"/>, <see cref="Chat.AddSigningKeys"/> and
        /// <see cref="Chat.AddPublicKeys"/>. The SDK picks the sender's key for the version the
        /// event carries.
        /// </summary>
        public IReadOnlyList<SigningKeyEntry>? SigningKeys { get; init; }
    }

    /// <summary>Parameters for <see cref="Chat.DecryptEvents"/>.</summary>
    public sealed class DecryptEventsParams
    {
        /// <summary>Create params with the required fields; <see cref="SigningKeys"/> defaults to null.</summary>
        /// <param name="events">
        /// The base64 events, as delivered. Their key changes supply the conversation keys the
        /// messages among them are decrypted with.
        /// </param>
        public DecryptEventsParams(IReadOnlyList<string> events)
        {
            Events = events;
        }

        /// <summary>The base64 events, as delivered.</summary>
        public IReadOnlyList<string> Events { get; }
        /// <summary>
        /// Signing keys of all participants; null or empty uses the keys stored via
        /// <see cref="Chat.SetSigningKeys"/>, <see cref="Chat.AddSigningKeys"/> and
        /// <see cref="Chat.AddPublicKeys"/>. <see cref="Chat.DecryptEventsAsync"/> fetches the
        /// stored keys a batch is missing only when none are passed here.
        /// </summary>
        public IReadOnlyList<SigningKeyEntry>? SigningKeys { get; init; }
    }

    /// <summary>Parameters for <see cref="Chat.EncryptFile"/>.</summary>
    public sealed class EncryptFileParams
    {
        /// <summary>
        /// Create params with the required fields; the conversation key pair defaults to the key
        /// cache.
        /// </summary>
        /// <param name="file">The file to encrypt.</param>
        /// <param name="eventB64">
        /// The <see cref="SendPayload.EventB64"/> of the payload that <see cref="Chat.EncryptMessage"/>
        /// or <see cref="Chat.EncryptReply"/> returned for the message carrying the file.
        /// </param>
        /// <param name="mediaHashKey">
        /// The media hash key the file's upload started with, as listed in the message's attachments.
        /// </param>
        public EncryptFileParams(byte[] file, string eventB64, string mediaHashKey)
        {
            File = file;
            EventB64 = eventB64;
            MediaHashKey = mediaHashKey;
        }

        /// <summary>The file to encrypt.</summary>
        public byte[] File { get; }
        /// <summary>The <see cref="SendPayload.EventB64"/> of the message carrying the file.</summary>
        public string EventB64 { get; }
        /// <summary>The media hash key the file's upload started with.</summary>
        public string MediaHashKey { get; }
        /// <summary>
        /// The raw 32-byte conversation key the message was encrypted under; with
        /// <see cref="ConversationKeyVersion"/> null too, it resolves from the key cache, as for
        /// <see cref="EncryptMessageParams"/>.
        /// </summary>
        public byte[]? ConversationKey { get; init; }
        /// <summary>The version of <see cref="ConversationKey"/>: the message's key version.</summary>
        public string? ConversationKeyVersion { get; init; }
    }

    /// <summary>
    /// Parameters for <see cref="Chat.FileEncryptor"/>: those of <see cref="EncryptFileParams"/>
    /// apart from the file, which is fed to the encryptor.
    /// </summary>
    public sealed class FileEncryptorParams
    {
        /// <summary>
        /// Create params with the required fields; the conversation key pair defaults to the key
        /// cache.
        /// </summary>
        /// <param name="eventB64">The <see cref="SendPayload.EventB64"/> of the message carrying the file.</param>
        /// <param name="mediaHashKey">
        /// The media hash key the file's upload started with, as listed in the message's attachments.
        /// </param>
        public FileEncryptorParams(string eventB64, string mediaHashKey)
        {
            EventB64 = eventB64;
            MediaHashKey = mediaHashKey;
        }

        /// <summary>The <see cref="SendPayload.EventB64"/> of the message carrying the file.</summary>
        public string EventB64 { get; }
        /// <summary>The media hash key the file's upload started with.</summary>
        public string MediaHashKey { get; }
        /// <summary>The raw 32-byte conversation key the message was encrypted under; null resolves it from the key cache.</summary>
        public byte[]? ConversationKey { get; init; }
        /// <summary>The version of <see cref="ConversationKey"/>: the message's key version.</summary>
        public string? ConversationKeyVersion { get; init; }
    }

    /// <summary>Parameters for <see cref="Chat.DecryptFile"/>.</summary>
    public sealed class DecryptFileParams
    {
        /// <summary>Create params with the conversation's key map.</summary>
        /// <param name="encrypted">The encrypted file, as downloaded.</param>
        /// <param name="eventB64">
        /// The base64 event of the message that carries the file, as passed to <see cref="Chat.DecryptEvent"/>.
        /// </param>
        /// <param name="conversationKeys">
        /// The conversation's key map, as passed to <see cref="Chat.DecryptEvent"/>; it must hold the key
        /// for the message's version. Null or empty takes the conversation's keys from the opt-in
        /// key cache (<see cref="Chat.SetCacheKeys"/>).
        /// </param>
        /// <param name="mediaHashKey">
        /// The file's media hash key from the decrypted message: a media attachment, a link card's
        /// banner or favicon, or media quoted in its reply preview.
        /// </param>
        public DecryptFileParams(
            byte[] encrypted,
            string eventB64,
            IReadOnlyDictionary<string, byte[]>? conversationKeys,
            string mediaHashKey)
        {
            Encrypted = encrypted;
            EventB64 = eventB64;
            ConversationKeys = conversationKeys ?? new Dictionary<string, byte[]>();
            MediaHashKey = mediaHashKey;
        }

        /// <summary>
        /// Create params without a key map: the conversation's keys come from the opt-in key
        /// cache (<see cref="Chat.SetCacheKeys"/>).
        /// </summary>
        /// <param name="encrypted">The encrypted file, as downloaded.</param>
        /// <param name="eventB64">
        /// The base64 event of the message that carries the file, as passed to <see cref="Chat.DecryptEvent"/>.
        /// </param>
        /// <param name="mediaHashKey">
        /// The file's media hash key from the decrypted message: a media attachment, a link card's
        /// banner or favicon, or media quoted in its reply preview.
        /// </param>
        public DecryptFileParams(byte[] encrypted, string eventB64, string mediaHashKey)
            : this(encrypted, eventB64, null, mediaHashKey)
        {
        }

        /// <summary>The encrypted file, as downloaded.</summary>
        public byte[] Encrypted { get; }
        /// <summary>The base64 event of the message that carries the file.</summary>
        public string EventB64 { get; }
        /// <summary>
        /// Version → raw 32-byte conversation key; empty when none were passed, which takes the
        /// conversation's keys from the opt-in key cache.
        /// </summary>
        public IReadOnlyDictionary<string, byte[]> ConversationKeys { get; }
        /// <summary>The file's media hash key from the decrypted message.</summary>
        public string MediaHashKey { get; }
    }

    /// <summary>
    /// Parameters for <see cref="Chat.FileDecryptor"/>: those of <see cref="DecryptFileParams"/>
    /// apart from the encrypted file, which is fed to the decryptor.
    /// </summary>
    public sealed class FileDecryptorParams
    {
        /// <summary>Create params with the conversation's key map.</summary>
        /// <param name="eventB64">
        /// The base64 event of the message that carries the file, as passed to <see cref="Chat.DecryptEvent"/>.
        /// </param>
        /// <param name="conversationKeys">
        /// The conversation's key map, as passed to <see cref="Chat.DecryptEvent"/>; it must hold the key
        /// for the message's version. Null or empty takes the conversation's keys from the opt-in
        /// key cache (<see cref="Chat.SetCacheKeys"/>).
        /// </param>
        /// <param name="mediaHashKey">
        /// The file's media hash key from the decrypted message: a media attachment, a link card's
        /// banner or favicon, or media quoted in its reply preview.
        /// </param>
        public FileDecryptorParams(
            string eventB64,
            IReadOnlyDictionary<string, byte[]>? conversationKeys,
            string mediaHashKey)
        {
            EventB64 = eventB64;
            ConversationKeys = conversationKeys ?? new Dictionary<string, byte[]>();
            MediaHashKey = mediaHashKey;
        }

        /// <summary>
        /// Create params without a key map: the conversation's keys come from the opt-in key
        /// cache (<see cref="Chat.SetCacheKeys"/>).
        /// </summary>
        /// <param name="eventB64">
        /// The base64 event of the message that carries the file, as passed to <see cref="Chat.DecryptEvent"/>.
        /// </param>
        /// <param name="mediaHashKey">
        /// The file's media hash key from the decrypted message: a media attachment, a link card's
        /// banner or favicon, or media quoted in its reply preview.
        /// </param>
        public FileDecryptorParams(string eventB64, string mediaHashKey)
            : this(eventB64, null, mediaHashKey)
        {
        }

        /// <summary>The base64 event of the message that carries the file.</summary>
        public string EventB64 { get; }
        /// <summary>
        /// Version → raw 32-byte conversation key; empty when none were passed, which takes the
        /// conversation's keys from the opt-in key cache.
        /// </summary>
        public IReadOnlyDictionary<string, byte[]> ConversationKeys { get; }
        /// <summary>The file's media hash key from the decrypted message.</summary>
        public string MediaHashKey { get; }
    }

    /// <summary>
    /// Parameters for <see cref="Chat.EncryptFileWithKey"/>: a file under a key you already hold
    /// rather than a file attached to a message, such as a group's avatar image under the
    /// conversation key whose version is signed next to the avatar URL, or an app's own files at
    /// rest.
    /// </summary>
    public sealed class EncryptFileWithKeyParams
    {
        /// <summary>Create params with the required fields.</summary>
        /// <param name="file">The file to encrypt.</param>
        /// <param name="key">The raw 32-byte key to encrypt the file under, such as a conversation key.</param>
        public EncryptFileWithKeyParams(byte[] file, byte[] key)
        {
            File = file;
            Key = key;
        }

        /// <summary>The file to encrypt.</summary>
        public byte[] File { get; }
        /// <summary>The raw 32-byte key to encrypt the file under.</summary>
        public byte[] Key { get; }
    }

    /// <summary>
    /// Parameters for <see cref="Chat.DecryptFileWithKey"/>: a file encrypted under a key you
    /// already hold, such as a group's avatar image under the conversation key for the version
    /// its avatar change names.
    /// </summary>
    public sealed class DecryptFileWithKeyParams
    {
        /// <summary>Create params with the required fields.</summary>
        /// <param name="encrypted">The encrypted file, as downloaded.</param>
        /// <param name="key">The raw 32-byte key the file was encrypted under.</param>
        public DecryptFileWithKeyParams(byte[] encrypted, byte[] key)
        {
            Encrypted = encrypted;
            Key = key;
        }

        /// <summary>The encrypted file, as downloaded.</summary>
        public byte[] Encrypted { get; }
        /// <summary>The raw 32-byte key the file was encrypted under.</summary>
        public byte[] Key { get; }
    }

    /// <summary>
    /// Parameters for <see cref="Chat.PrepareMessageDelete"/>.
    /// A delete is a signed plaintext event, not an encrypted message, so no
    /// conversation key is involved: the result is an action signature the
    /// caller submits alongside the delete request.
    /// </summary>
    public sealed class MessageDeleteParams
    {
        /// <summary>Create params with the required fields; all optional fields default to null.</summary>
        /// <param name="conversationId">ID of the conversation the messages belong to.</param>
        /// <param name="sequenceIds">Sequence IDs of the messages to delete.</param>
        /// <param name="deleteForAll">
        /// Delete for every participant (true, own messages only) or only from
        /// the caller's view (false).
        /// </param>
        public MessageDeleteParams(
            string conversationId,
            IReadOnlyList<string> sequenceIds,
            bool deleteForAll)
        {
            ConversationId = conversationId;
            SequenceIds = sequenceIds;
            DeleteForAll = deleteForAll;
        }

        /// <summary>ID of the conversation the messages belong to.</summary>
        public string ConversationId { get; }
        /// <summary>Sequence IDs of the messages to delete.</summary>
        public IReadOnlyList<string> SequenceIds { get; }
        /// <summary>Delete for every participant (true, own messages only) or only from the caller's view (false).</summary>
        public bool DeleteForAll { get; }
        /// <summary>User ID of the sender signing the delete; resolves from the session identity when null.</summary>
        public string? SenderId { get; init; }
        /// <summary>Version of the sender's signing key; resolves from the session identity when null.</summary>
        public string? SigningKeyVersion { get; init; }
    }

    /// <summary>
    /// Parameters for <see cref="Chat.PrepareMarkConversationRead"/>.
    /// A read receipt is a signed plaintext event, not an encrypted message, so
    /// no conversation key is involved: the result is an action signature the
    /// caller submits alongside the mark-read request.
    /// </summary>
    public sealed class MarkConversationReadParams
    {
        /// <summary>Create params with the required fields; all optional fields default to null.</summary>
        /// <param name="conversationId">ID of the conversation being marked read.</param>
        /// <param name="seenUntilSequenceId">Sequence ID of the newest event read.</param>
        public MarkConversationReadParams(string conversationId, string seenUntilSequenceId)
        {
            ConversationId = conversationId;
            SeenUntilSequenceId = seenUntilSequenceId;
        }

        /// <summary>ID of the conversation being marked read.</summary>
        public string ConversationId { get; }
        /// <summary>Sequence ID of the newest event read.</summary>
        public string SeenUntilSequenceId { get; }
        /// <summary>When the conversation was read, in milliseconds since the Unix epoch; the current time when null.</summary>
        public long? SeenAtMsec { get; init; }
        /// <summary>User ID of the sender signing the read receipt; resolves from the session identity when null.</summary>
        public string? SenderId { get; init; }
        /// <summary>Version of the sender's signing key; resolves from the session identity when null.</summary>
        public string? SigningKeyVersion { get; init; }
    }

    /// <summary>
    /// A screen-capture setting signed by <see cref="Chat.PrepareScreenCapture"/>.
    /// Blocking names are the events X clients sign. Detection names are the
    /// events this SDK's verifier reconstructs.
    /// </summary>
    public enum ScreenCaptureChange
    {
        BlockingEnabled,
        BlockingDisabled,
        DetectionEnabled,
        DetectionDisabled,
    }

    /// <summary>
    /// Parameters for <see cref="Chat.PrepareGroupMembersRemove"/>. The call rotates the
    /// conversation key for the members who stay. With no <see cref="PublicKeys"/> passed, it
    /// reads the stored public keys (<see cref="Chat.AddPublicKeys"/>) of
    /// <see cref="RemainingMemberIds"/>, and fails when one of them has none stored.
    /// <see cref="Chat.PrepareGroupMembersRemoveAsync"/> fetches the ones not stored through
    /// <see cref="Chat.ResolvePublicKeys"/> first.
    /// </summary>
    public sealed class GroupMembersRemoveParams
    {
        /// <summary>
        /// Create params that pass no public keys: name the members who stay with
        /// <see cref="RemainingMemberIds"/>.
        /// </summary>
        /// <param name="conversationId">ID of the group conversation.</param>
        /// <param name="userIds">User IDs being removed.</param>
        public GroupMembersRemoveParams(string conversationId, IReadOnlyList<string> userIds)
            : this(null, conversationId, userIds)
        {
        }

        /// <summary>Create params with the required fields; all optional fields default to null.</summary>
        /// <param name="publicKeys">
        /// Identity public keys of the members who stay, yours included; null or empty to read
        /// the stored ones of <see cref="RemainingMemberIds"/>.
        /// </param>
        /// <param name="conversationId">ID of the group conversation.</param>
        /// <param name="userIds">User IDs being removed.</param>
        public GroupMembersRemoveParams(
            IReadOnlyList<PublicKeyInput>? publicKeys,
            string conversationId,
            IReadOnlyList<string> userIds)
        {
            PublicKeys = publicKeys ?? Array.Empty<PublicKeyInput>();
            ConversationId = conversationId;
            UserIds = userIds;
        }

        /// <summary>
        /// Identity public keys of the members who stay, yours included; the new key is encrypted
        /// for them, and a member left out can't read what the group sends under it. Empty when
        /// none were passed, and the stored ones of <see cref="RemainingMemberIds"/> are read.
        /// </summary>
        public IReadOnlyList<PublicKeyInput> PublicKeys { get; }
        /// <summary>
        /// User IDs of the members who stay, yours included. Read when <see cref="PublicKeys"/>
        /// is empty: the new key is encrypted for their stored public keys.
        /// </summary>
        public IReadOnlyList<string>? RemainingMemberIds { get; init; }
        public string ConversationId { get; }
        public IReadOnlyList<string> UserIds { get; }
        /// <summary>
        /// The group's current title, re-encrypted under the new conversation key; recipients'
        /// decrypt drops the re-encryption rather than show a change. Pass it when the group has
        /// one; null leaves it out.
        /// </summary>
        public string? Title { get; init; }
        /// <summary>
        /// The group's current description, handled as <see cref="Title"/> is. Pass it when the
        /// group has one; null leaves it out.
        /// </summary>
        public string? Description { get; init; }
        public string? SenderId { get; init; }
        public string? SigningKeyVersion { get; init; }
    }

    /// <summary>Parameters for <see cref="Chat.PrepareGroupLeave"/>. Leave does not rotate the key.</summary>
    public sealed class GroupLeaveParams
    {
        public GroupLeaveParams(string conversationId) => ConversationId = conversationId;
        public string ConversationId { get; }
        public string? PromoteAdminId { get; init; }
        public string? ConversationKeyVersion { get; init; }
        public string? SenderId { get; init; }
        public string? SigningKeyVersion { get; init; }
    }

    /// <summary>
    /// Parameters for <see cref="Chat.PrepareGroupTitleChange"/>. <see cref="NewTitle"/> is plaintext: the
    /// call encrypts it under the conversation key, <see cref="ConversationKey"/> /
    /// <see cref="ConversationKeyVersion"/> or, both null, the key cache.
    /// </summary>
    public sealed class GroupTitleChangeParams
    {
        public GroupTitleChangeParams(string conversationId, string newTitle)
        {
            ConversationId = conversationId;
            NewTitle = newTitle;
        }

        public string ConversationId { get; }
        /// <summary>The group's new title, as plaintext.</summary>
        public string NewTitle { get; }
        public string? SenderId { get; init; }
        public string? SigningKeyVersion { get; init; }
        /// <summary>Raw 32-byte conversation key; resolves from the key cache when null.</summary>
        public byte[]? ConversationKey { get; init; }
        /// <summary>Version of the conversation key; resolves from the key cache when null.</summary>
        public string? ConversationKeyVersion { get; init; }
    }

    /// <summary>
    /// Parameters for <see cref="Chat.PrepareGroupAvatarChange"/>. A group's avatar URL is not
    /// encrypted: <see cref="NewAvatarUrl"/> is the media URL of the avatar image, which the app
    /// encrypts under the conversation key and uploads first.
    /// </summary>
    public sealed class GroupAvatarChangeParams
    {
        /// <summary>Create params with the version of the key the avatar image is encrypted under.</summary>
        /// <param name="conversationId">The group's conversation id.</param>
        /// <param name="newAvatarUrl">The media URL of the group's new avatar image.</param>
        /// <param name="conversationKeyVersion">
        /// Version of the conversation key the avatar image is encrypted under. Null or empty
        /// signs the version of the conversation's newest key in the opt-in key cache
        /// (<see cref="Chat.SetCacheKeys"/>).
        /// </param>
        public GroupAvatarChangeParams(string conversationId, string newAvatarUrl, string? conversationKeyVersion)
        {
            ConversationId = conversationId;
            NewAvatarUrl = newAvatarUrl;
            ConversationKeyVersion = conversationKeyVersion ?? "";
        }

        /// <summary>
        /// Create params without a key version: the call signs the version of the conversation's
        /// newest key in the opt-in key cache (<see cref="Chat.SetCacheKeys"/>).
        /// </summary>
        /// <param name="conversationId">The group's conversation id.</param>
        /// <param name="newAvatarUrl">The media URL of the group's new avatar image.</param>
        public GroupAvatarChangeParams(string conversationId, string newAvatarUrl)
            : this(conversationId, newAvatarUrl, null)
        {
        }

        public string ConversationId { get; }
        /// <summary>The media URL of the group's new avatar image, signed and sent as is.</summary>
        public string NewAvatarUrl { get; }
        /// <summary>
        /// Version of the conversation key the avatar image is encrypted under; empty when none
        /// was passed, which signs the version of the conversation's newest cached key.
        /// </summary>
        public string ConversationKeyVersion { get; }
        public string? SenderId { get; init; }
        public string? SigningKeyVersion { get; init; }
    }

    /// <summary>
    /// Parameters for <see cref="Chat.PrepareGroupDescriptionChange"/>. <see cref="NewDescription"/> is plaintext: the
    /// call encrypts it under the conversation key, <see cref="ConversationKey"/> /
    /// <see cref="ConversationKeyVersion"/> or, both null, the key cache.
    /// </summary>
    public sealed class GroupDescriptionChangeParams
    {
        public GroupDescriptionChangeParams(string conversationId, string newDescription)
        {
            ConversationId = conversationId;
            NewDescription = newDescription;
        }

        public string ConversationId { get; }
        /// <summary>The group's new description, as plaintext.</summary>
        public string NewDescription { get; }
        public string? SenderId { get; init; }
        public string? SigningKeyVersion { get; init; }
        /// <summary>Raw 32-byte conversation key; resolves from the key cache when null.</summary>
        public byte[]? ConversationKey { get; init; }
        /// <summary>Version of the conversation key; resolves from the key cache when null.</summary>
        public string? ConversationKeyVersion { get; init; }
    }

    /// <summary>Parameters for <see cref="Chat.PrepareGroupAdminsAdd"/>.</summary>
    public sealed class GroupAdminsAddParams
    {
        public GroupAdminsAddParams(string conversationId, IReadOnlyList<string> userIds)
        {
            ConversationId = conversationId;
            UserIds = userIds;
        }

        public string ConversationId { get; }
        public IReadOnlyList<string> UserIds { get; }
        public string? SenderId { get; init; }
        public string? SigningKeyVersion { get; init; }
    }

    /// <summary>Parameters for <see cref="Chat.PrepareGroupAdminsRemove"/>.</summary>
    public sealed class GroupAdminsRemoveParams
    {
        public GroupAdminsRemoveParams(string conversationId, IReadOnlyList<string> userIds)
        {
            ConversationId = conversationId;
            UserIds = userIds;
        }

        public string ConversationId { get; }
        public IReadOnlyList<string> UserIds { get; }
        public string? SenderId { get; init; }
        public string? SigningKeyVersion { get; init; }
    }

    /// <summary>Parameters for <see cref="Chat.PrepareGroupInviteEnable"/>.</summary>
    public sealed class GroupInviteEnableParams
    {
        public GroupInviteEnableParams(string conversationId, string inviteUrl)
        {
            ConversationId = conversationId;
            InviteUrl = inviteUrl;
        }

        public string ConversationId { get; }
        public string InviteUrl { get; }
        public long? ExpiresAtMsec { get; init; }
        public string? AffiliateId { get; init; }
        public string? SenderId { get; init; }
        public string? SigningKeyVersion { get; init; }
    }

    /// <summary>Parameters for <see cref="Chat.PrepareGroupInviteDisable"/>.</summary>
    public sealed class GroupInviteDisableParams
    {
        public GroupInviteDisableParams(string conversationId) => ConversationId = conversationId;
        public string ConversationId { get; }
        public string? DisabledBy { get; init; }
        public string? SenderId { get; init; }
        public string? SigningKeyVersion { get; init; }
    }

    /// <summary>Parameters for <see cref="Chat.PrepareGroupJoinRequest"/>.</summary>
    public sealed class GroupJoinRequestParams
    {
        public GroupJoinRequestParams(string conversationId) => ConversationId = conversationId;
        public string ConversationId { get; }
        public string? RequestingUserId { get; init; }
        /// <summary>Optional 10-character invite token included in <see cref="PreparedAction.RequestBody"/> when set.</summary>
        public string? Token { get; init; }
        public string? SenderId { get; init; }
        public string? SigningKeyVersion { get; init; }
    }

    /// <summary>Parameters for <see cref="Chat.PrepareGroupJoinReject"/>.</summary>
    public sealed class GroupJoinRejectParams
    {
        public GroupJoinRejectParams(string conversationId, IReadOnlyList<string> userIds)
        {
            ConversationId = conversationId;
            UserIds = userIds;
        }

        public string ConversationId { get; }
        public IReadOnlyList<string> UserIds { get; }
        public string? SenderId { get; init; }
        public string? SigningKeyVersion { get; init; }
    }

    /// <summary>Parameters for <see cref="Chat.PrepareMessageTtlChange"/>.</summary>
    public sealed class MessageTtlChangeParams
    {
        public MessageTtlChangeParams(string conversationId, long ttlMsec)
        {
            ConversationId = conversationId;
            TtlMsec = ttlMsec;
        }

        public string ConversationId { get; }
        public long TtlMsec { get; }
        public string? SenderId { get; init; }
        public string? SigningKeyVersion { get; init; }
    }

    /// <summary>Parameters for <see cref="Chat.PrepareMessageTtlRemove"/>.</summary>
    public sealed class MessageTtlRemoveParams
    {
        public MessageTtlRemoveParams(string conversationId) => ConversationId = conversationId;
        public string ConversationId { get; }
        public string? SenderId { get; init; }
        public string? SigningKeyVersion { get; init; }
    }

    /// <summary>
    /// Parameters for <see cref="Chat.PrepareConversationMute"/>.
    /// <see cref="Muted"/> true signs a mute, false an unmute.
    /// </summary>
    public sealed class ConversationMuteParams
    {
        /// <summary>Create params with the required fields; all optional fields default to null.</summary>
        /// <param name="conversationId">ID of the conversation: a group id or a one-to-one id, in either <c>A:B</c> or <c>A-B</c> form.</param>
        /// <param name="muted">True signs a mute, false an unmute.</param>
        public ConversationMuteParams(string conversationId, bool muted)
        {
            ConversationId = conversationId;
            Muted = muted;
        }

        /// <summary>ID of the conversation.</summary>
        public string ConversationId { get; }
        /// <summary>True signs a mute, false an unmute.</summary>
        public bool Muted { get; }
        /// <summary>User ID of the sender signing the action; resolves from the session identity when null.</summary>
        public string? SenderId { get; init; }
        /// <summary>Version of the sender's signing key; resolves from the session identity when null.</summary>
        public string? SigningKeyVersion { get; init; }
    }

    /// <summary>Parameters for <see cref="Chat.PrepareScreenCapture"/>.</summary>
    public sealed class ScreenCaptureParams
    {
        public ScreenCaptureParams(string conversationId, ScreenCaptureChange change)
        {
            ConversationId = conversationId;
            Change = change;
        }

        public string ConversationId { get; }
        public ScreenCaptureChange Change { get; }
        public string? SenderId { get; init; }
        public string? SigningKeyVersion { get; init; }
    }

    /// <summary>
    /// Parameters for <see cref="Chat.PrepareConversationArchive"/>.
    /// <see cref="Archived"/> true signs an archive, false an unarchive.
    /// </summary>
    public sealed class ConversationArchiveParams
    {
        /// <summary>Create params with the required fields; all optional fields default to null.</summary>
        /// <param name="conversationId">ID of the conversation: a group id or a one-to-one id, in either <c>A:B</c> or <c>A-B</c> form.</param>
        /// <param name="archived">True signs an archive, false an unarchive.</param>
        public ConversationArchiveParams(string conversationId, bool archived)
        {
            ConversationId = conversationId;
            Archived = archived;
        }

        /// <summary>ID of the conversation.</summary>
        public string ConversationId { get; }
        /// <summary>True signs an archive, false an unarchive.</summary>
        public bool Archived { get; }
        /// <summary>User ID of the sender signing the action; resolves from the session identity when null.</summary>
        public string? SenderId { get; init; }
        /// <summary>Version of the sender's signing key; resolves from the session identity when null.</summary>
        public string? SigningKeyVersion { get; init; }
    }

    /// <summary>
    /// Parameters for <see cref="Chat.PrepareConversationDelete"/>.
    /// </summary>
    public sealed class ConversationDeleteParams
    {
        /// <summary>Create params with the required fields; all optional fields default to null.</summary>
        /// <param name="conversationId">ID of the conversation: a group id or a one-to-one id, in either <c>A:B</c> or <c>A-B</c> form.</param>
        public ConversationDeleteParams(string conversationId)
        {
            ConversationId = conversationId;
        }

        /// <summary>ID of the conversation.</summary>
        public string ConversationId { get; }
        /// <summary>User ID of the sender signing the delete; resolves from the session identity when null.</summary>
        public string? SenderId { get; init; }
        /// <summary>Version of the sender's signing key; resolves from the session identity when null.</summary>
        public string? SigningKeyVersion { get; init; }
    }
}
