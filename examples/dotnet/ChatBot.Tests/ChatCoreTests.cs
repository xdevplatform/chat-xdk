using System.Text.Json;
using ChatXdk;
using ChatBot;
using Xunit;

namespace ChatBot.Tests;

/// <summary>
/// Offline tests for the .NET example's crypto core.
///
/// These drive the REAL ChatXdk binding through the same <see cref="ChatCore"/>
/// the bot uses — no mocking. They prove an actual encrypt -> decrypt round-trip
/// and that the binding reproduces the committed key vectors.
/// </summary>
public class ChatCoreTests
{
    private sealed record Vectors(
        string PrivateKeysConcatB64,
        string ConversationKeyB64,
        string IdentityPublicB64,
        string SigningPublicB64,
        string EventMessageB64,
        string EventSenderId,
        string EventConversationId,
        string EventConversationKeyVersion,
        string EventMessageKeyB64,
        string MessageKeyConversationKeyHex,
        string MessageKeyConversationKeyVersion,
        string MediaFirstHashKey,
        string MediaFirstEncryptedB64,
        string MediaFirstPlaintextB64,
        string MediaSecondHashKey,
        string MediaSecondEncryptedB64,
        string MediaSecondPlaintextB64);

    private static Vectors LoadVectors()
    {
        // Walk up from the test binary until we find the repo's fixtures.
        var dir = AppContext.BaseDirectory;
        string? path = null;
        for (var d = new DirectoryInfo(dir); d is not null; d = d.Parent)
        {
            var candidate = Path.Combine(d.FullName, "tests", "fixtures", "sdk_vectors.json");
            if (File.Exists(candidate)) { path = candidate; break; }
        }
        Assert.NotNull(path);
        using var doc = JsonDocument.Parse(File.ReadAllText(path!));
        var r = doc.RootElement;
        return new Vectors(
            r.GetProperty("private_keys_concat_b64").GetString()!,
            r.GetProperty("conversation_key_b64").GetString()!,
            r.GetProperty("identity_public_b64").GetString()!,
            r.GetProperty("signing_public_b64").GetString()!,
            r.GetProperty("event_message_b64").GetString()!,
            r.GetProperty("event_sender_id").GetString()!,
            r.GetProperty("event_conversation_id").GetString()!,
            r.GetProperty("event_conversation_key_version").GetString()!,
            r.GetProperty("event_message_key_b64").GetString()!,
            r.GetProperty("message_key_conversation_key_hex").GetString()!,
            r.GetProperty("message_key_conversation_key_version").GetString()!,
            r.GetProperty("media_first_hash_key").GetString()!,
            r.GetProperty("media_first_encrypted_b64").GetString()!,
            r.GetProperty("media_first_plaintext_b64").GetString()!,
            r.GetProperty("media_second_hash_key").GetString()!,
            r.GetProperty("media_second_encrypted_b64").GetString()!,
            r.GetProperty("media_second_plaintext_b64").GetString()!);
    }

    private static ChatCore LoadedCore(Vectors v)
    {
        var core = new ChatCore();
        core.LoadKeys(v.PrivateKeysConcatB64, "1");
        return core;
    }

    [Fact]
    public void LoadKeys_Matches_Fixture_Public_Keys()
    {
        var v = LoadVectors();
        using var core = LoadedCore(v);
        var keys = core.PublicKeys();
        Assert.Equal(v.IdentityPublicB64, keys.Identity);
        Assert.Equal(v.SigningPublicB64, keys.Signing);
    }

    [Fact]
    public void SetIdentity_Needs_The_Registered_Version()
    {
        // Freshly generated keys have no registered version yet, so the bot
        // cannot sign as itself until LoadKeys provides one.
        using var core = new ChatCore();
        core.GenerateAndRegister();
        var err = Assert.Throws<InvalidOperationException>(() => core.SetIdentity("12345"));
        Assert.Contains("signing key version unknown", err.Message);
    }

    [Fact]
    public void Group_Title_Change_Encrypts_The_Title_It_Signs()
    {
        var v = LoadVectors();
        using var core = LoadedCore(v);
        core.SetIdentity("12345");
        var key = Convert.FromBase64String(v.ConversationKeyB64);
        const string title = "hello from the dotnet example";
        var prepared = core.PrepareGroupTitleChange("g123", title, key, "1");
        Assert.NotEqual(title, prepared.EncryptedValue);
        Assert.Equal("1", prepared.ConversationKeyVersion);
        Assert.Equal(title, core.Decrypt(prepared.EncryptedValue, key));
    }

    [Fact]
    public async Task Conversation_Key_Prepare_And_Decrypt_Roundtrip()
    {
        var v = LoadVectors();
        using var core = LoadedCore(v);
        core.SetIdentity("910002");
        var prepared = await core.PrepareConversationKeyChangeAsync(new[]
        {
            new PublicKeyInput { UserId = "910002", IdentityPublicKey = v.IdentityPublicB64, PublicKeyVersion = "1" },
        }, "conv-1");
        Assert.Single(prepared.ConversationParticipantKeys);
        var decrypted = core.DecryptConversationKey(prepared.ConversationParticipantKeys[0].EncryptedConversationKey);
        Assert.Equal(prepared.ConversationKey, decrypted);
    }

    [Fact]
    public void EncryptReply_Produces_Sendable_Payload()
    {
        var v = LoadVectors();
        using var core = LoadedCore(v);
        core.SetIdentity("12345");
        var key = Convert.FromBase64String(v.ConversationKeyB64);
        var body = core.EncryptReply("6789:12345", "pong", key, "1710000000000");
        Assert.Equal("6789-12345", body.RestConversationId);
        Assert.False(string.IsNullOrEmpty(body.RequestBody.GetProperty("encoded_message_create_event").GetString()));
        Assert.False(string.IsNullOrEmpty(body.RequestBody.GetProperty("encoded_message_event_signature").GetString()));
        Assert.False(string.IsNullOrEmpty(body.RequestBody.GetProperty("message_id").GetString()));
        Assert.False(string.IsNullOrEmpty(body.RequestBody.GetProperty("xdk_version").GetString()));
    }

    /// <summary>A Thrift string field: its id, then the value's length and bytes.</summary>
    private static byte[] ThriftString(int id, string value)
    {
        var bytes = System.Text.Encoding.UTF8.GetBytes(value);
        var header = new byte[]
        {
            11, (byte)(id >> 8), (byte)id,
            (byte)(bytes.Length >> 24), (byte)(bytes.Length >> 16), (byte)(bytes.Length >> 8), (byte)bytes.Length,
        };
        return header.Concat(bytes).ToArray();
    }

    /// <summary>The event as delivered: <paramref name="eventB64"/> with the
    /// sequence id the server assigns, prepended as Thrift string field 1.</summary>
    internal static string Delivered(string eventB64, string sequenceId) =>
        Convert.ToBase64String(ThriftString(1, sequenceId).Concat(Convert.FromBase64String(eventB64)).ToArray());

    /// <summary>A signed action as delivered: the event the server relays for
    /// <paramref name="action"/>, an entry of a prepared change's action
    /// signatures, from <paramref name="senderId"/> in
    /// <paramref name="conversationId"/>, with the sequence id the server
    /// assigns.</summary>
    internal static string DeliveredAction(ActionSignature action, string senderId, string conversationId, string sequenceId)
    {
        var signed = action.MessageEventSignature;
        var delivered = ThriftString(1, sequenceId)
            .Concat(ThriftString(2, action.MessageId))
            .Concat(ThriftString(3, senderId))
            .Concat(ThriftString(4, conversationId))
            .Concat(new byte[] { 12, 0, 7 })
            .Concat(Convert.FromBase64String(action.EncodedMessageEventDetail))
            .Concat(new byte[] { 12, 0, 9 })
            .Concat(ThriftString(1, signed.Signature))
            .Concat(ThriftString(2, signed.PublicKeyVersion))
            .Concat(ThriftString(3, signed.SignatureVersion))
            .Concat(new byte[] { 0, 0 })
            .ToArray();
        return Convert.ToBase64String(delivered);
    }

    /// <summary>A core with fresh keys as a user, and the keys others hold for it.</summary>
    internal sealed class Party : IDisposable
    {
        public Party(string userId)
        {
            UserId = userId;
            var (registration, privateKeysB64) = Core.GenerateAndRegister();
            PrivateKeysB64 = privateKeysB64;
            Core.LoadKeys(privateKeysB64, "1");
            Core.SetIdentity(userId);
            var key = registration.PublicKey;
            PublicKey = new PublicKeyInput
            {
                UserId = userId,
                IdentityPublicKey = key.PublicKey,
                PublicKeyVersion = "1",
            };
            ApiPublicKeys = new List<JsonElement>
            {
                JsonSerializer.SerializeToElement(new Dictionary<string, object?>
                {
                    ["public_key_version"] = "1",
                    ["public_key"] = key.PublicKey,
                    ["signing_public_key"] = key.SigningPublicKey,
                    ["identity_public_key_signature"] = key.IdentityPublicKeySignature,
                    ["juicebox_config"] = null,
                }),
            };
        }

        public ChatCore Core { get; } = new();
        public string UserId { get; }

        /// <summary>This user's private-key blob, registered under key version 1.</summary>
        public string PrivateKeysB64 { get; }

        public PublicKeyInput PublicKey { get; }

        /// <summary>This user's records as the X API returns them: the
        /// <c>data</c> array of <c>GET /2/users/{id}/public_keys</c>.</summary>
        public List<JsonElement> ApiPublicKeys { get; }

        public void Dispose() => Core.Dispose();
    }

    /// <summary>A public-key fetch that serves the records of
    /// <paramref name="parties"/> and notes each user it is asked for in
    /// <paramref name="asked"/>. It fails for any other user.</summary>
    internal static Func<string, Task<List<JsonElement>>> PublicKeysOf(List<string> asked, params Party[] parties) =>
        userId =>
        {
            asked.Add(userId);
            return Task.FromResult(parties.Single(party => party.UserId == userId).ApiPublicKeys);
        };

    /// <summary>A page of a group's events: the key change an admin made, who
    /// sent no message, and a message a member sent under the new key. The
    /// bot is a member too, and holds neither user's public keys.</summary>
    private sealed class GroupPage : IDisposable
    {
        private GroupPage(Party admin, Party member, Party bot, string[] events)
        {
            Admin = admin;
            Member = member;
            Bot = bot;
            Events = events;
        }

        public Party Admin { get; }
        public Party Member { get; }
        public Party Bot { get; }
        public string[] Events { get; }

        public static async Task<GroupPage> CreateAsync()
        {
            var admin = new Party("5001");
            var member = new Party("5002");
            var bot = new Party("5003");
            var prepared = await admin.Core.PrepareConversationKeyChangeAsync(
                new[] { admin.PublicKey, member.PublicKey, bot.PublicKey }, "g900");
            var keyChange = DeliveredAction(prepared.ActionSignatures[0], admin.UserId, "g900", "2100000000000000000");
            var body = member.Core.EncryptReply(
                "g900", "hello group", prepared.ConversationKey, prepared.ConversationKeyVersion);
            return new GroupPage(
                admin, member, bot, new[] { keyChange, Delivered(body.EventB64, "2100000000000000001") });
        }

        public void Dispose()
        {
            Admin.Dispose();
            Member.Dispose();
            Bot.Dispose();
        }
    }

    [Fact]
    public async Task DecryptBatch_Fetches_The_Keys_Of_The_Member_Who_Made_A_Key_Change()
    {
        using var page = await GroupPage.CreateAsync();
        var bot = page.Bot.Core;

        // With no way to fetch public keys the page names the keys it lacks.
        // The key change does not verify, so its key is dropped and the
        // message does not decrypt.
        var unverified = await bot.DecryptBatchAsync(page.Events);
        Assert.Empty(unverified.Events);
        Assert.Equal("5001", unverified.MissingSigningKeys["0"].UserId);
        Assert.Equal("5002", unverified.MissingSigningKeys["1"].UserId);

        var asked = new List<string>();
        bot.FetchPublicKeysWith(PublicKeysOf(asked, page.Admin, page.Member));
        var result = await bot.DecryptBatchAsync(page.Events);
        Assert.Equal(new[] { "5001", "5002" }, asked);
        Assert.Empty(result.Errors);
        Assert.Empty(result.MissingSigningKeys);
        Assert.Empty(result.UnverifiedKeyChanges);
        Assert.Equal(
            new[] { null, "hello group" },
            result.Events.Select(decrypted => EventHelpers.MessageText(decrypted.Event)));

        // The SDK stored the keys it fetched: the next page fetches none.
        await bot.DecryptBatchAsync(page.Events);
        Assert.Equal(2, asked.Count);
    }

    [Fact]
    public async Task A_Public_Key_Fetch_That_Fails_Leaves_Out_That_User_Alone()
    {
        using var page = await GroupPage.CreateAsync();
        var bot = page.Bot.Core;

        // The fetch serves the member's keys and fails for the admin's.
        var asked = new List<string>();
        bot.FetchPublicKeysWith(PublicKeysOf(asked, page.Member));
        var result = await bot.DecryptBatchAsync(page.Events);

        Assert.Equal(new[] { "5001", "5002" }, asked);
        var missing = Assert.Single(result.MissingSigningKeys);
        Assert.Equal("0", missing.Key);
        Assert.Equal("5001", missing.Value.UserId);
        Assert.Empty(result.Events);
    }

    [Fact]
    public async Task Prepare_Calls_Passed_No_Public_Keys_Fetch_Their_Members_Keys()
    {
        using var admin = new Party("5001");
        using var member = new Party("5002");
        using var joiner = new Party("5004");
        var asked = new List<string>();
        admin.Core.FetchPublicKeysWith(PublicKeysOf(asked, admin, member, joiner));

        // A one-to-one named by the other user's id: the keys of both users.
        var rotated = await admin.Core.PrepareConversationKeyChangeAsync(null, member.UserId);
        Assert.Equal("5001:5002", rotated.ConversationId);
        Assert.Equal(new[] { "5001", "5002" }, asked);
        Assert.Equal(
            new[] { "5001", "5002" },
            rotated.ConversationParticipantKeys.Select(key => key.UserId).OrderBy(id => id, StringComparer.Ordinal).ToArray());

        // The SDK stored those keys: a group of the same users fetches none.
        var created = await admin.Core.PrepareGroupCreateAsync(
            null, "g900", new[] { "5001", "5002" }, new[] { "5001" });
        Assert.Equal(2, created.ConversationParticipantKeys.Count);
        Assert.Equal(2, asked.Count);

        // A member add fetches the keys of the member who joins.
        var added = await admin.Core.PrepareGroupMembersChangeAsync(
            null, "g900", new[] { "5004" }, new[] { "5001", "5002" }, new[] { "5001" });
        Assert.Equal(3, added.ConversationParticipantKeys.Count);
        Assert.Equal(new[] { "5001", "5002", "5004" }, asked);

        // A removal names the members who stay.
        var removed = await admin.Core.PrepareGroupMembersRemoveAsync(
            null, "g900", new[] { "5004" }, new[] { "5001", "5002" });
        Assert.Equal(
            new[] { "5001", "5002" },
            removed.ConversationParticipantKeys.Select(key => key.UserId).OrderBy(id => id, StringComparer.Ordinal).ToArray());
        Assert.Equal(3, asked.Count);
    }

    [Fact]
    public async Task DecryptBatch_Empty_Is_Safe()
    {
        var v = LoadVectors();
        using var core = LoadedCore(v);
        var result = await core.DecryptBatchAsync(Array.Empty<string>());
        Assert.Empty(result.Events);
    }

    [Fact]
    public void DecryptOne_Rejects_Garbage()
    {
        var v = LoadVectors();
        using var core = LoadedCore(v);
        Assert.ThrowsAny<Exception>(() =>
            core.DecryptOne("not-valid-base64!!!", new Dictionary<string, byte[]>()));
    }

    [Theory]
    [InlineData(true, "Archived")]
    [InlineData(false, "Unarchived")]
    public async Task PrepareConversationArchive_Signs_Archive_And_Unarchive(bool archived, string setting)
    {
        // The signed action is sendable as it is, and a recipient verifies it
        // as the setting it signs.
        using var user = new Party("5001");
        var prepared = user.Core.PrepareConversationArchive("g123", archived);
        var sig = Assert.Single(prepared.ActionSignatures);
        Assert.False(string.IsNullOrEmpty(sig.MessageId));
        Assert.False(string.IsNullOrEmpty(sig.EncodedMessageEventDetail));
        Assert.False(string.IsNullOrEmpty(sig.MessageEventSignature.Signature));

        user.Core.FetchPublicKeysWith(PublicKeysOf(new List<string>(), user));
        var result = await user.Core.DecryptBatchAsync(
            new[] { DeliveredAction(sig, user.UserId, "g123", "2100000000000000000") });
        Assert.Empty(result.Errors);
        var evt = Assert.Single(result.Events).Event;
        Assert.Equal("SettingsChange", evt.GetProperty("type").GetString());
        Assert.True(evt.GetProperty("verified").GetBoolean());
        Assert.Equal(setting, evt.GetProperty("change").GetProperty("setting").GetString());
    }

    [Fact]
    public async Task PrepToRequest_Maps_The_Rest_Shape()
    {
        // The mapper output is exactly what the X API's write endpoints take;
        // a drifted field name here breaks every flow in the live e2e.
        var v = LoadVectors();
        using var core = LoadedCore(v);
        core.SetIdentity("1000");
        var prep = await core.PrepareConversationKeyChangeAsync(new[]
        {
            new PublicKeyInput { UserId = "1000", IdentityPublicKey = v.IdentityPublicB64, PublicKeyVersion = "1" },
        }, "1000:2000");
        var signingPub = core.PublicKeys().Signing;

        // Assert on the serialized form — the exact JSON the HTTP layer posts.
        using var doc = JsonDocument.Parse(
            JsonSerializer.Serialize(EventHelpers.PrepToRequest(prep)));
        var body = doc.RootElement;

        Assert.Equal(prep.ConversationKeyVersion, body.GetProperty("conversation_key_version").GetString());
        var pk = Assert.Single(body.GetProperty("conversation_participant_keys").EnumerateArray());
        Assert.Equal(
            new[] { "encrypted_conversation_key", "public_key_version", "user_id" },
            pk.EnumerateObject().Select(p => p.Name).OrderBy(n => n, StringComparer.Ordinal).ToArray());
        var sig = Assert.Single(body.GetProperty("action_signatures").EnumerateArray());
        Assert.Equal(prep.ActionSignatures[0].MessageId, sig.GetProperty("message_id").GetString());
        Assert.False(string.IsNullOrEmpty(sig.GetProperty("encoded_message_event_detail").GetString()));
        var inner = sig.GetProperty("message_event_signature");
        Assert.Equal(signingPub, inner.GetProperty("signing_public_key").GetString());
        Assert.False(string.IsNullOrEmpty(inner.GetProperty("signature").GetString()));
        Assert.False(string.IsNullOrEmpty(inner.GetProperty("public_key_version").GetString()));
    }

    [Fact]
    public async Task RemovalToRequest_Rotates_For_Members_Who_Stay()
    {
        var v = LoadVectors();
        using var core = LoadedCore(v);
        core.SetIdentity("1000");
        var prep = await core.PrepareGroupMembersRemoveAsync(new[]
        {
            new PublicKeyInput { UserId = "1000", IdentityPublicKey = v.IdentityPublicB64, PublicKeyVersion = "1" },
        }, "g123", new[] { "2000" });

        using var doc = JsonDocument.Parse(
            JsonSerializer.Serialize(EventHelpers.RemovalToRequest(prep)));
        var body = doc.RootElement;

        Assert.Equal("2000", Assert.Single(body.GetProperty("user_ids").EnumerateArray()).GetString());
        Assert.Equal(2, body.GetProperty("action_signatures").GetArrayLength());
        var rotation = body.GetProperty("group_key_rotation_data");
        Assert.Equal(prep.ConversationKeyVersion, rotation.GetProperty("conversation_key_version").GetString());
        var pk = Assert.Single(rotation.GetProperty("conversation_participant_keys").EnumerateArray());
        Assert.Equal("1000", pk.GetProperty("user_id").GetString());
        Assert.Equal(
            new[] { "encrypted_conversation_key", "public_key_version", "user_id" },
            pk.EnumerateObject().Select(p => p.Name).OrderBy(n => n, StringComparer.Ordinal).ToArray());
        Assert.False(body.TryGetProperty("conversation_key_version", out _));
        Assert.False(body.TryGetProperty("conversation_participant_keys", out _));
    }

    [Fact]
    public async Task PrepareGroupCreate_Yields_Two_Signatures()
    {
        var v = LoadVectors();
        using var core = LoadedCore(v);
        core.SetIdentity("1000");
        const string title = "hello from the dotnet example";
        var prep = await core.PrepareGroupCreateAsync(new[]
        {
            new PublicKeyInput { UserId = "1000", IdentityPublicKey = v.IdentityPublicB64, PublicKeyVersion = "1" },
        }, "g123", new[] { "1000" }, new[] { "1000" }, title);
        Assert.Equal(2, prep.ActionSignatures.Count);
        Assert.NotNull(prep.ConversationKey);
        Assert.Equal(32, prep.ConversationKey.Length);
        // The title goes out encrypted under the new key: the group_name the
        // create request sends.
        Assert.Equal(title, core.Decrypt(prep.EncryptedTitle!, prep.ConversationKey));
    }

    [Fact]
    public void PrepareConversationMute_Signs_Mute_And_Unmute()
    {
        var v = LoadVectors();
        using var core = LoadedCore(v);
        core.SetIdentity("1000");
        foreach (var muted in new[] { true, false })
        {
            var prepared = core.PrepareConversationMute("g123", muted);
            var sig = Assert.Single(prepared.ActionSignatures);
            Assert.False(string.IsNullOrEmpty(sig.MessageId));
            Assert.False(string.IsNullOrEmpty(sig.EncodedMessageEventDetail));
            Assert.False(string.IsNullOrEmpty(sig.MessageEventSignature.Signature));
            Assert.Equal(core.PublicKeys().Signing, sig.MessageEventSignature.SigningPublicKey);
        }
    }

    [Fact]
    public void EncryptReaction_Produces_Sendable_Payload()
    {
        var v = LoadVectors();
        using var core = LoadedCore(v);
        core.SetIdentity(v.EventSenderId);
        var convKey = Convert.FromBase64String(v.ConversationKeyB64);
        // React to the fixture raw event: the conversation id and target
        // sequence id are derived from it by the SDK.
        var body = core.EncryptReaction(
            add: true,
            targetEventB64: v.EventMessageB64,
            emoji: "\U0001F44D",
            conversationKey: convKey,
            conversationKeyVersion: v.EventConversationKeyVersion);
        Assert.False(string.IsNullOrEmpty(body.MessageId));
        Assert.False(string.IsNullOrEmpty(body.RequestBody.GetProperty("encoded_message_create_event").GetString()));
        Assert.False(string.IsNullOrEmpty(body.RequestBody.GetProperty("encoded_message_event_signature").GetString()));
        Assert.False(string.IsNullOrEmpty(body.RequestBody.GetProperty("xdk_version").GetString()));
    }

    [Fact]
    public void Attachment_Targets_Reach_The_Core()
    {
        // A reply or reaction to one attachment names an attachment_id the raw
        // event carries; the SDK decrypts the event to check it. The fixture
        // message carries no attachment, so the SDK rejects the id, naming it.
        var v = LoadVectors();
        using var core = LoadedCore(v);
        core.SetIdentity(v.EventSenderId);
        var convKey = Convert.FromBase64String(v.ConversationKeyB64);
        foreach (var add in new[] { true, false })
        {
            var ex = Assert.Throws<ChatXdkException>(() => core.EncryptReaction(
                add, v.EventMessageB64, "\U0001F44D", convKey, v.EventConversationKeyVersion,
                targetAttachmentId: "att-1"));
            Assert.Contains("target_attachment_id 'att-1' not found", ex.Message);
        }
        var replyEx = Assert.Throws<ChatXdkException>(() => core.EncryptReply(
            v.EventConversationId, "the first one", convKey, v.EventConversationKeyVersion,
            replyToEvent: v.EventMessageB64, replyToAttachmentId: "att-1"));
        Assert.Contains("reply_to_attachment_id 'att-1' not found", replyEx.Message);
    }

    [Fact]
    public async Task EncryptForward_Round_Trips_The_Original_And_The_Comment()
    {
        // A user rotates a group's key and forwards a message under it, then
        // reads the page back: the key change, then the forward.
        using var user = new Party("5001");
        var prepared = await user.Core.PrepareConversationKeyChangeAsync(new[] { user.PublicKey }, "g900");
        var keyChange = DeliveredAction(prepared.ActionSignatures[0], user.UserId, "g900", "2100000000000000000");
        var body = user.Core.EncryptForward(
            "g900",
            "the original message",
            text: "look at this",
            conversationKey: prepared.ConversationKey,
            conversationKeyVersion: prepared.ConversationKeyVersion);
        user.Core.FetchPublicKeysWith(PublicKeysOf(new List<string>(), user));

        var result = await user.Core.DecryptBatchAsync(
            new[] { keyChange, Delivered(body.EventB64, "2100000000000000001") });
        Assert.Empty(result.Errors);
        Assert.Equal(2, result.Events.Count);
        var content = result.Events[1].Event.GetProperty("content");
        Assert.Equal("look at this", content.GetProperty("text").GetString());
        Assert.Equal(
            "the original message",
            content.GetProperty("forwarded_message").GetProperty("message_text").GetString());
        Assert.Equal("MESSAGE_FORWARD_SHEET", content.GetProperty("sent_from").GetString());
    }

    [Fact]
    public void Media_Encrypt_Decrypt_Roundtrip()
    {
        // The message-first media flow: the message names the file by the media
        // hash key its upload started with, the file is encrypted from the
        // message's EventB64 in chunks, and it decrypts through that event. A
        // truncated file is detected.
        var v = LoadVectors();
        using var core = LoadedCore(v);
        core.SetIdentity("1000");
        var convKey = Convert.FromBase64String(v.ConversationKeyB64);
        var convKeys = new Dictionary<string, byte[]> { ["1"] = convKey };
        var plaintext = new byte[300_000];
        for (var i = 0; i < plaintext.Length; i++) plaintext[i] = (byte)((i * 31 + 7) % 256);
        var encryptedSize = ChatXdkUtilities.EncryptedFileSize((ulong)plaintext.Length);
        var body = core.EncryptReply(
            "1000:2000",
            "a photo",
            convKey,
            "1",
            attachments: new[] { AttachmentDescriptor.Media("photo", 4, 3, (long)encryptedSize, "photo.bin", 5) });
        Assert.False(string.IsNullOrEmpty(body.EventB64));

        var ciphertext = core.EncryptMedia(plaintext, body.EventB64, convKey, "1", "photo");
        Assert.Equal(encryptedSize, (ulong)ciphertext.Length);
        Assert.Equal(plaintext, core.DecryptMedia(ciphertext, body.EventB64, convKeys, "photo"));
        var ex = Assert.Throws<ChatXdkException>(
            () => core.DecryptMedia(ciphertext[..^4], body.EventB64, convKeys, "photo"));
        Assert.Contains("truncated", ex.Message);
    }

    [Fact]
    public void Media_From_The_Fixture_Message_Opens()
    {
        // Media encrypted by another client opens through its message's event.
        var v = LoadVectors();
        using var core = LoadedCore(v);
        var convKeys = new Dictionary<string, byte[]>
        {
            [v.MessageKeyConversationKeyVersion] = Convert.FromHexString(v.MessageKeyConversationKeyHex),
        };
        foreach (var (hashKey, encryptedB64, plaintextB64) in new[]
        {
            (v.MediaFirstHashKey, v.MediaFirstEncryptedB64, v.MediaFirstPlaintextB64),
            (v.MediaSecondHashKey, v.MediaSecondEncryptedB64, v.MediaSecondPlaintextB64),
        })
        {
            Assert.Equal(
                Convert.FromBase64String(plaintextB64),
                core.DecryptMedia(Convert.FromBase64String(encryptedB64), v.EventMessageKeyB64, convKeys, hashKey));
        }
    }

    [Fact]
    public void Threaded_Reply_With_Entities_And_Ttl_Encrypts()
    {
        var v = LoadVectors();
        using var core = LoadedCore(v);
        core.SetIdentity(v.EventSenderId);
        var convKey = Convert.FromBase64String(v.ConversationKeyB64);
        // Reply by raw event: the preview is derived from the fixture event,
        // which was encrypted under the same fixture key + version.
        var body = core.EncryptReply(
            v.EventConversationId,
            "@user hello",
            convKey,
            v.EventConversationKeyVersion,
            replyToEvent: v.EventMessageB64,
            entities: new[] { new EntityDescriptor(0, 5, "mention") },
            ttlMsec: 60_000);
        Assert.False(string.IsNullOrEmpty(body.RequestBody.GetProperty("encoded_message_create_event").GetString()));
    }

    [Fact]
    public async Task SenderOnly_ColdCache_AsyncSends_And_Recovery_Pass_Rest_And_Group_Ids()
    {
        using var alice = new Party("100");
        using var bob = new Party("200");

        async Task<(ConversationKeyRecord Record, string Version)> MakeRecordAsync(
            Party signer, Party[] members, string conversationId)
        {
            var prepared = await signer.Core.PrepareConversationKeyChangeAsync(
                members.Select(m => m.PublicKey).ToList(), conversationId);
            var encoded = DeliveredAction(
                prepared.ActionSignatures[0], signer.UserId, conversationId, "2100000000000000000");
            return (new ConversationKeyRecord
            {
                KeyVersion = prepared.ConversationKeyVersion,
                ConversationId = conversationId,
                EncodedEvent = encoded,
            }, prepared.ConversationKeyVersion);
        }

        var (dm1, _) = await MakeRecordAsync(bob, new[] { alice, bob }, "100:200");
        await Task.Delay(5);
        var (dm2, dm2Ver) = await MakeRecordAsync(bob, new[] { alice, bob }, "100:200");
        var (group1, _) = await MakeRecordAsync(bob, new[] { alice, bob }, "g900");

        var latestDm = dm1;
        var asked = new List<string>();
        alice.Core.FetchPublicKeysWith(PublicKeysOf(new List<string>(), alice, bob));
        alice.Core.FetchConversationKeysWith((convId, versions) =>
        {
            asked.Add($"{convId}|{string.Join(",", versions)}");
            if (convId == "100-200")
                return Task.FromResult<IReadOnlyList<ConversationKeyRecord>?>(new[] { latestDm });
            if (convId == "g900")
                return Task.FromResult<IReadOnlyList<ConversationKeyRecord>?>(new[] { group1 });
            return Task.FromResult<IReadOnlyList<ConversationKeyRecord>?>(Array.Empty<ConversationKeyRecord>());
        });

        var sent = await alice.Core.EncryptReplyAsync("100:200", "sender-only hello");
        Assert.Equal(new[] { "100-200|" }, asked);

        bob.Core.FetchPublicKeysWith(PublicKeysOf(new List<string>(), alice, bob));
        bob.Core.FetchConversationKeysWith((convId, _) =>
            Task.FromResult<IReadOnlyList<ConversationKeyRecord>?>(
                convId == "100-200" ? new[] { dm1 } : Array.Empty<ConversationKeyRecord>()));
        var bobDec = await bob.Core.DecryptBatchAsync(new[] { sent.EventB64 });
        Assert.Empty(bobDec.Errors);
        Assert.Single(bobDec.Events);
        Assert.Equal("100:200", bobDec.Events[0].Event.GetProperty("conversation_id").GetString());
        Assert.Equal("sender-only hello", EventHelpers.MessageText(bobDec.Events[0].Event));

        asked.Clear();
        alice.Core.SetCacheKeys(false);
        alice.Core.SetCacheKeys(true);
        var fwd = await alice.Core.EncryptForwardAsync("100:200", "forwarded");
        Assert.False(string.IsNullOrEmpty(fwd.EventB64));
        Assert.Equal(new[] { "100-200|" }, asked);

        asked.Clear();
        var title = await alice.Core.PrepareGroupTitleChangeAsync("g900", "Cold Group Title");
        Assert.False(string.IsNullOrEmpty(title.EncryptedValue));
        Assert.Equal(new[] { "g900|" }, asked);

        asked.Clear();
        latestDm = dm2;
        var recovery = await alice.Core.RecoverSendAsync("100:200", SendProblem.ConversationKeyOutOfDate);
        Assert.Equal(SendRecoveryAction.Reencrypt, recovery.Action);
        Assert.Equal(dm2Ver, recovery.ConversationKeyVersion);
        Assert.Equal(new[] { "100-200|" }, asked);
    }
}
