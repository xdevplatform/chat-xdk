// Cross-target compatibility tests: run the same known-answer vectors and
// bidirectional ciphertext exchange across net8.0 and net472 (.NET Framework 4.7.2).

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.Tasks;
using Xunit;
using static ChatXdk.Tests.KeyChangeSignerTests;

namespace ChatXdk.Tests
{
    public class CrossTargetInteropTests
    {
        private const string EnvWritePath = "CHAT_XDK_CROSS_TARGET_WRITE";
        private const string EnvReadPath = "CHAT_XDK_CROSS_TARGET_READ";

        private static string CurrentTargetTag =>
#if NETFRAMEWORK
            "net472";
#else
            "net8.0";
#endif

        private sealed class CrossTargetBundle
        {
            [JsonPropertyName("producer_target")] public string ProducerTarget { get; init; } = "";
            [JsonPropertyName("alice_user_id")] public string AliceUserId { get; init; } = "";
            [JsonPropertyName("bob_user_id")] public string BobUserId { get; init; } = "";
            [JsonPropertyName("key_version")] public string KeyVersion { get; init; } = "";
            [JsonPropertyName("conversation_id")] public string ConversationId { get; init; } = "";
            [JsonPropertyName("bob_private_keys_b64")] public string BobPrivateKeysB64 { get; init; } = "";
            [JsonPropertyName("alice_public_key_record")] public PublicKeyRecord AlicePublicKeyRecord { get; init; } = new();
            [JsonPropertyName("key_change_event_b64")] public string KeyChangeEventB64 { get; init; } = "";
            [JsonPropertyName("encrypted_conversation_key_for_bob")] public string EncryptedConversationKeyForBob { get; init; } = "";
            [JsonPropertyName("conversation_key_version")] public string ConversationKeyVersion { get; init; } = "";
            [JsonPropertyName("v0_message_event_b64")] public string V0MessageEventB64 { get; init; } = "";
            [JsonPropertyName("v0_message_text")] public string V0MessageText { get; init; } = "";
            [JsonPropertyName("v1_message_event_b64")] public string V1MessageEventB64 { get; init; } = "";
            [JsonPropertyName("v1_message_text")] public string V1MessageText { get; init; } = "";
            [JsonPropertyName("v1_reply_event_b64")] public string V1ReplyEventB64 { get; init; } = "";
            [JsonPropertyName("v1_reply_text")] public string V1ReplyText { get; init; } = "";
            [JsonPropertyName("media_hash_key")] public string MediaHashKey { get; init; } = "";
            [JsonPropertyName("media_plaintext_b64")] public string MediaPlaintextB64 { get; init; } = "";
            [JsonPropertyName("media_encrypted_whole_b64")] public string MediaEncryptedWholeB64 { get; init; } = "";
            [JsonPropertyName("media_encrypted_chunked_b64")] public string MediaEncryptedChunkedB64 { get; init; } = "";
            [JsonPropertyName("standalone_file_key_b64")] public string StandaloneFileKeyB64 { get; init; } = "";
            [JsonPropertyName("standalone_file_encrypted_b64")] public string StandaloneFileEncryptedB64 { get; init; } = "";
            [JsonPropertyName("signed_data_b64")] public string SignedDataB64 { get; init; } = "";
            [JsonPropertyName("signature_b64")] public string SignatureB64 { get; init; } = "";
        }

        private static byte[] ThriftStringField(int id, string value)
        {
            var bytes = Encoding.UTF8.GetBytes(value);
            var header = new byte[]
            {
                11, (byte)(id >> 8), (byte)id,
                (byte)(bytes.Length >> 24), (byte)(bytes.Length >> 16), (byte)(bytes.Length >> 8), (byte)bytes.Length,
            };
            return header.Concat(bytes).ToArray();
        }

        private static byte[] ThriftStructField(int id, byte[] body) =>
            new byte[] { 12, (byte)(id >> 8), (byte)id }.Concat(body).ToArray();

        private static string DeliverEvent(string eventB64, string sequenceId) =>
            Convert.ToBase64String(ThriftStringField(1, sequenceId).Concat(Convert.FromBase64String(eventB64)).ToArray());

        private static string DeliverAction(ActionSignature action, string senderId, string conversationId, string sequenceId)
        {
            var signed = action.MessageEventSignature;
            var signature = ThriftStringField(1, signed.Signature)
                .Concat(ThriftStringField(2, signed.PublicKeyVersion))
                .Concat(ThriftStringField(3, signed.SignatureVersion))
                .Append((byte)0)
                .ToArray();
            var delivered = ThriftStringField(1, sequenceId)
                .Concat(ThriftStringField(2, action.MessageId))
                .Concat(ThriftStringField(3, senderId))
                .Concat(ThriftStringField(4, conversationId))
                .Concat(ThriftStructField(7, Convert.FromBase64String(action.EncodedMessageEventDetail)))
                .Concat(ThriftStructField(9, signature))
                .Append((byte)0)
                .ToArray();
            return Convert.ToBase64String(delivered);
        }

        private static CrossTargetBundle ProduceBundle()
        {
            const string aliceId = "7001";
            const string bobId = "7002";
            const string keyVersion = "1";
            const string mediaHashKey = "cross-target-media-1";
            const string v0Text = "Hello v0 from " + "café 🚀";
            const string v1Text = "Hello v1 with media — café 🔐";
            const string v1ReplyText = "Threaded v1 reply across targets";

            using var alice = new Chat();
            var aliceReg = alice.GenerateKeypairs().PublicKey;
            alice.SetIdentity(new SetIdentityParams(aliceId, keyVersion));
            alice.SetCacheKeys(true);

            using var bob = new Chat();
            var bobReg = bob.GenerateKeypairs().PublicKey;
            var bobExported = bob.ExportKeys();

            // 1. Conversation key wrap (1:1 Alice <-> Bob)
            var prepared = alice.PrepareConversationKeyChange(new ConversationKeyChangeParams(
                new[]
                {
                    new PublicKeyInput { UserId = aliceId, IdentityPublicKey = aliceReg.PublicKey, PublicKeyVersion = keyVersion },
                    new PublicKeyInput { UserId = bobId, IdentityPublicKey = bobReg.PublicKey, PublicKeyVersion = keyVersion },
                }));
            var bobParticipantKey = Assert.Single(prepared.ConversationParticipantKeys, k => k.UserId == bobId);
            var keyChangeEvent = DeliverAction(
                prepared.ActionSignatures[0], aliceId, prepared.ConversationId, EnforcedSequence);

            // 2. v0 message (explicit v1_send: false override)
            using var aliceV0 = FeatureTestEnvironment.V0Chat();
            aliceV0.ImportKeys(new ImportKeysParams(alice.ExportKeys()!) { SigningKeyVersion = keyVersion });
            aliceV0.SetIdentity(new SetIdentityParams(aliceId, keyVersion));
            FeatureTestEnvironment.WaitForV0(aliceV0);
            var v0Payload = aliceV0.EncryptMessage(new EncryptMessageParams(prepared.ConversationId, v0Text)
            {
                ConversationKey = prepared.ConversationKey,
                ConversationKeyVersion = prepared.ConversationKeyVersion,
            });
            Assert.Equal("7", v0Payload.SignatureInfo.SignatureVersion);
            var v0Event = DeliverEvent(v0Payload.EventB64, "2100000000000000002");

            // 3. v1 message + media + reply (default)
            using var aliceV1 = FeatureTestEnvironment.V1Chat();
            aliceV1.ImportKeys(new ImportKeysParams(alice.ExportKeys()!) { SigningKeyVersion = keyVersion });
            aliceV1.SetIdentity(new SetIdentityParams(aliceId, keyVersion));
            FeatureTestEnvironment.WaitForV1(aliceV1);

            var mediaPlaintext = Enumerable.Range(0, 4096).Select(i => (byte)((i * 37 + 13) & 0xFF)).ToArray();
            var encryptedSize = (long)ChatXdkUtilities.EncryptedFileSize((ulong)mediaPlaintext.Length);
            var mediaSha = Convert.ToBase64String(TestCompat.Sha256(mediaPlaintext));
            var v1Payload = aliceV1.EncryptMessage(new EncryptMessageParams(prepared.ConversationId, v1Text)
            {
                ConversationKey = prepared.ConversationKey,
                ConversationKeyVersion = prepared.ConversationKeyVersion,
                Attachments = new[]
                {
                    AttachmentDescriptor.Media(mediaHashKey, 640, 480, encryptedSize, "sample.bin", 5, null, mediaSha),
                },
            });
            Assert.Equal("10", v1Payload.SignatureInfo.SignatureVersion);
            var v1Event = DeliverEvent(v1Payload.EventB64, "2100000000000000003");

            // 4. Media encrypt (both whole and incremental FileEncryptor) + standalone EncryptFileWithKey
            var mediaEncryptedWhole = aliceV1.EncryptFile(new EncryptFileParams(mediaPlaintext, v1Payload.EventB64, mediaHashKey)
            {
                ConversationKey = prepared.ConversationKey,
                ConversationKeyVersion = prepared.ConversationKeyVersion,
            });
            byte[] mediaEncryptedChunked;
            using (var enc = aliceV1.FileEncryptor(new FileEncryptorParams(v1Payload.EventB64, mediaHashKey)
            {
                ConversationKey = prepared.ConversationKey,
                ConversationKeyVersion = prepared.ConversationKeyVersion,
            }))
            {
                var chunks = new List<byte>();
                for (var i = 0; i < mediaPlaintext.Length; i += 777)
                    chunks.AddRange(enc.Push(TestCompat.Slice(mediaPlaintext, i, Math.Min(777, mediaPlaintext.Length - i))));
                chunks.AddRange(enc.Finish());
                mediaEncryptedChunked = chunks.ToArray();
            }
            var standaloneKey = Enumerable.Range(0, 32).Select(i => (byte)(0xA0 + i)).ToArray();
            var standaloneEncrypted = aliceV1.EncryptFileWithKey(new EncryptFileWithKeyParams(mediaPlaintext, standaloneKey));

            // 5. v1 threaded reply
            var v1ReplyPayload = aliceV1.EncryptReply(new EncryptReplyParams(prepared.ConversationId, v1ReplyText, v1Event)
            {
                ConversationKey = prepared.ConversationKey,
                ConversationKeyVersion = prepared.ConversationKeyVersion,
            });
            Assert.Equal("10", v1ReplyPayload.SignatureInfo.SignatureVersion);
            var v1ReplyEvent = DeliverEvent(v1ReplyPayload.EventB64, "2100000000000000004");

            // 6. Application ECDSA signature
            var signedData = Encoding.UTF8.GetBytes("cross-target-signature-payload-v1");
            var signature = alice.Sign(signedData);

            return new CrossTargetBundle
            {
                ProducerTarget = CurrentTargetTag,
                AliceUserId = aliceId,
                BobUserId = bobId,
                KeyVersion = keyVersion,
                ConversationId = prepared.ConversationId,
                BobPrivateKeysB64 = Convert.ToBase64String(bobExported),
                AlicePublicKeyRecord = new PublicKeyRecord
                {
                    PublicKeyVersion = keyVersion,
                    PublicKey = aliceReg.PublicKey,
                    SigningPublicKey = aliceReg.SigningPublicKey,
                    IdentityPublicKeySignature = aliceReg.IdentityPublicKeySignature,
                },
                KeyChangeEventB64 = keyChangeEvent,
                EncryptedConversationKeyForBob = bobParticipantKey.EncryptedConversationKey,
                ConversationKeyVersion = prepared.ConversationKeyVersion,
                V0MessageEventB64 = v0Event,
                V0MessageText = v0Text,
                V1MessageEventB64 = v1Event,
                V1MessageText = v1Text,
                V1ReplyEventB64 = v1ReplyEvent,
                V1ReplyText = v1ReplyText,
                MediaHashKey = mediaHashKey,
                MediaPlaintextB64 = Convert.ToBase64String(mediaPlaintext),
                MediaEncryptedWholeB64 = Convert.ToBase64String(mediaEncryptedWhole),
                MediaEncryptedChunkedB64 = Convert.ToBase64String(mediaEncryptedChunked),
                StandaloneFileKeyB64 = Convert.ToBase64String(standaloneKey),
                StandaloneFileEncryptedB64 = Convert.ToBase64String(standaloneEncrypted),
                SignedDataB64 = Convert.ToBase64String(signedData),
                SignatureB64 = Convert.ToBase64String(signature),
            };
        }

        private static void VerifyBundle(CrossTargetBundle b)
        {
            using var bob = new Chat();
            var bobKeys = Convert.FromBase64String(b.BobPrivateKeysB64);
            try
            {
                bob.ImportKeys(new ImportKeysParams(bobKeys) { SigningKeyVersion = b.KeyVersion });
            }
            finally
            {
                Array.Clear(bobKeys, 0, bobKeys.Length);
            }
            bob.SetIdentity(new SetIdentityParams(b.BobUserId, b.KeyVersion));
            bob.SetCacheKeys(true);

            // 1. Key binding + application ECDSA signature verification
            Assert.True(bob.VerifyKeyBinding(
                b.AlicePublicKeyRecord.PublicKey,
                b.AlicePublicKeyRecord.SigningPublicKey,
                b.AlicePublicKeyRecord.IdentityPublicKeySignature));
            Assert.True(bob.Verify(
                b.AlicePublicKeyRecord.SigningPublicKey,
                Convert.FromBase64String(b.SignatureB64),
                Convert.FromBase64String(b.SignedDataB64)));

            // 2. Direct ECIES conversation key unwrap
            var unwrappedKey = bob.DecryptConversationKey(b.EncryptedConversationKeyForBob);
            Assert.Equal(32, unwrappedKey.Length);

            // 3. Batch decrypt key change + v0 message + v1 message + v1 reply via stored public keys
            bob.AddPublicKeys(new Dictionary<string, IReadOnlyList<PublicKeyRecord>>
            {
                [b.AliceUserId] = new[] { b.AlicePublicKeyRecord },
            });
            var batch = bob.DecryptEvents(new DecryptEventsParams(new[]
            {
                b.KeyChangeEventB64,
                b.V0MessageEventB64,
                b.V1MessageEventB64,
                b.V1ReplyEventB64,
            }));

            Assert.Empty(batch.Errors);
            Assert.Empty(batch.UnverifiedKeyChanges);
            Assert.Empty(batch.UndecryptableKeyChanges);
            Assert.Empty(batch.MissingSigningKeys);
            Assert.Equal(b.ConversationKeyVersion, batch.ConversationKeys.LatestVersion);
            Assert.Equal(unwrappedKey, batch.ConversationKeys.Keys[b.ConversationKeyVersion]);

            var messages = batch.Events
                .Select(e => e.Event)
                .Where(e => e.GetProperty("type").GetString() == "Message")
                .ToList();
            Assert.Equal(3, messages.Count);
            Assert.Equal(b.V0MessageText, messages[0].GetProperty("content").GetProperty("text").GetString());
            Assert.Equal(b.V1MessageText, messages[1].GetProperty("content").GetProperty("text").GetString());
            Assert.Equal(b.V1ReplyText, messages[2].GetProperty("content").GetProperty("text").GetString());
            Assert.All(messages, m => Assert.True(m.GetProperty("verified").GetBoolean()));

            // 4. Media decrypt (whole, chunked, and standalone key)
            var expectedMedia = Convert.FromBase64String(b.MediaPlaintextB64);
            var wholeDecrypted = bob.DecryptFile(new DecryptFileParams(
                Convert.FromBase64String(b.MediaEncryptedWholeB64), b.V1MessageEventB64, b.MediaHashKey));
            Assert.Equal(expectedMedia, wholeDecrypted);

            var chunkedCipher = Convert.FromBase64String(b.MediaEncryptedChunkedB64);
            using (var dec = bob.FileDecryptor(new FileDecryptorParams(b.V1MessageEventB64, b.MediaHashKey)))
            {
                var output = new List<byte>();
                for (var i = 0; i < chunkedCipher.Length; i += 512)
                    output.AddRange(dec.Push(TestCompat.Slice(chunkedCipher, i, Math.Min(512, chunkedCipher.Length - i))));
                output.AddRange(dec.Finish());
                Assert.Equal(expectedMedia, output.ToArray());
            }

            var standaloneDecrypted = bob.DecryptFileWithKey(new DecryptFileWithKeyParams(
                Convert.FromBase64String(b.StandaloneFileEncryptedB64),
                Convert.FromBase64String(b.StandaloneFileKeyB64)));
            Assert.Equal(expectedMedia, standaloneDecrypted);
        }

        [Fact]
        public void CrossTargetBundle_RoundTripsAndExchangesWhenConfigured()
        {
            var produced = ProduceBundle();
            VerifyBundle(produced);

            var writePath = Environment.GetEnvironmentVariable(EnvWritePath);
            if (!string.IsNullOrEmpty(writePath))
            {
                var dir = Path.GetDirectoryName(writePath);
                if (!string.IsNullOrEmpty(dir))
                    Directory.CreateDirectory(dir);
                File.WriteAllText(writePath, JsonSerializer.Serialize(produced));
            }

            var readPath = Environment.GetEnvironmentVariable(EnvReadPath);
            if (!string.IsNullOrEmpty(readPath))
            {
                Assert.True(File.Exists(readPath), $"Cross-target bundle not found at {readPath}");
                var foreign = JsonSerializer.Deserialize<CrossTargetBundle>(File.ReadAllText(readPath))!;
                Assert.NotEqual(CurrentTargetTag, foreign.ProducerTarget);
                VerifyBundle(foreign);
            }
        }

        [Fact]
        public async Task FeatureSwitch_AndPinUnlockContracts_HoldOnEveryTarget()
        {
            // Verify GET /2/chat/features can roll sends back to v0 ("7") identically on both targets.
            using (var server = new FeatureServer())
            using (var chat = new Chat(null, server.Endpoint, TimeSpan.FromSeconds(2), TimeSpan.FromMinutes(5)))
            {
                chat.GenerateKeypairs();
                var deadline = DateTime.UtcNow.AddSeconds(10);
                string version = "10";
                while (DateTime.UtcNow < deadline)
                {
                    version = chat.EncryptMessage(new EncryptMessageParams("conv-1", "v0 check")
                    {
                        SenderId = "1001",
                        SigningKeyVersion = "1",
                        ConversationKey = new byte[32],
                        ConversationKeyVersion = "1",
                    }).SignatureInfo.SignatureVersion;
                    if (version == "7")
                        break;
                    await Task.Delay(20);
                }
                Assert.Equal("7", version);
            }

            // Verify Juicebox PIN unlock config & error contracts + caller PIN buffer zeroing.
            var pin = Encoding.UTF8.GetBytes("2580");
            try
            {
                using var unconfigured = new Chat();
                var missing = Assert.Throws<ChatXdkException>(() => unconfigured.Unlock(pin));
                Assert.Equal(ChatXdkErrorKind.InvalidState, missing.Kind);

                var xApiJuiceboxConfig = @"{
                    ""key_store_token_map_json"": ""{\""realms\"":[{\""id\"":\""aa11\"",\""address\"":\""https://realm-b.example/\""},{\""id\"":\""bb22\"",\""address\"":\""https://realm-east.example/\"",\""public_key\"":\""e8b2\""}],\""register_threshold\"":2,\""recover_threshold\"":2,\""pin_hashing_mode\"":\""Standard2019\""}"",
                    ""max_guess_count"": 20,
                    ""token_map"": [
                        {""key"": ""aa11"", ""value"": {""address"": ""https://realm-b.example/"", ""token"": ""t1""}},
                        {""key"": ""bb22"", ""value"": {""address"": ""https://realm-east.example/"", ""token"": ""t2""}}
                    ]
                }";
                using var configured = new Chat(xApiJuiceboxConfig);
                Assert.False(configured.IsUnlocked);

                var wrongPin = ChatXdkException.FromDocument(
                    "{\"kind\":\"invalid_pin\",\"message\":\"Juicebox error: Invalid PIN: guesses_remaining=19\",\"guesses_remaining\":19}");
                Assert.Equal(ChatXdkErrorKind.InvalidPin, wrongPin.Kind);
                Assert.Equal(19, wrongPin.GuessesRemaining);
            }
            finally
            {
                Array.Clear(pin, 0, pin.Length);
            }
            Assert.All(pin, b => Assert.Equal((byte)0, b));
        }
    }
}
