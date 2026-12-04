using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Xunit;

namespace ChatXdk.Tests
{
    public class ConversationKeysTests
    {
        private const string EnforcedSequence = "2100000000000000000";

        private static byte[] StringField(int id, string value)
        {
            var bytes = Encoding.UTF8.GetBytes(value);
            var header = new byte[]
            {
                11, (byte)(id >> 8), (byte)id,
                (byte)(bytes.Length >> 24), (byte)(bytes.Length >> 16), (byte)(bytes.Length >> 8), (byte)bytes.Length,
            };
            return header.Concat(bytes).ToArray();
        }

        private static byte[] StructField(int id, byte[] body) =>
            new byte[] { 12, (byte)(id >> 8), (byte)id }.Concat(body).ToArray();

        private static string DeliveredAction(
            ActionSignature action,
            string senderId,
            string conversationId,
            string sequenceId)
        {
            var signed = action.MessageEventSignature;
            var signature = StringField(1, signed.Signature)
                .Concat(StringField(2, signed.PublicKeyVersion))
                .Concat(StringField(3, signed.SignatureVersion))
                .Concat(new byte[] { 0 })
                .ToArray();
            var delivered = StringField(1, sequenceId)
                .Concat(StringField(2, action.MessageId))
                .Concat(StringField(3, senderId))
                .Concat(StringField(4, conversationId))
                .Concat(StructField(7, Convert.FromBase64String(action.EncodedMessageEventDetail)))
                .Concat(StructField(9, signature))
                .Concat(new byte[] { 0 })
                .ToArray();
            return Convert.ToBase64String(delivered);
        }

        private sealed class TestParty : IDisposable
        {
            public TestParty(string userId, string version = "1")
            {
                UserId = userId;
                Version = version;
                Chat = new Chat();
                var reg = Chat.GenerateKeypairs().PublicKey;
                Chat.SetIdentity(new SetIdentityParams(userId, version));
                Record = new PublicKeyRecord
                {
                    PublicKeyVersion = version,
                    PublicKey = reg.PublicKey,
                    SigningPublicKey = reg.SigningPublicKey,
                    IdentityPublicKeySignature = reg.IdentityPublicKeySignature,
                };
                PublicKey = new PublicKeyInput
                {
                    UserId = userId,
                    IdentityPublicKey = reg.PublicKey,
                    PublicKeyVersion = version,
                };
            }

            public string UserId { get; }
            public string Version { get; }
            public Chat Chat { get; }
            public PublicKeyRecord Record { get; }
            public PublicKeyInput PublicKey { get; }

            public void Dispose() => Chat.Dispose();
        }

        private static IReadOnlyDictionary<string, IReadOnlyList<PublicKeyRecord>> PkMap(params TestParty[] parties) =>
            parties.ToDictionary(
                p => p.UserId,
                p => (IReadOnlyList<PublicKeyRecord>)new[] { p.Record });

        private static (ConversationKeyRecord Record, string Version) MakeKeyRecord(
            TestParty signer,
            TestParty[] members,
            string conversationId)
        {
            var prepared = signer.Chat.PrepareConversationKeyChange(new ConversationKeyChangeParams(
                members.Select(m => m.PublicKey).ToArray())
            {
                ConversationId = conversationId,
                SenderId = signer.UserId,
                SigningKeyVersion = signer.Version,
            });
            var ev = DeliveredAction(prepared.ActionSignatures[0], signer.UserId, conversationId, EnforcedSequence);
            return (
                new ConversationKeyRecord
                {
                    KeyVersion = prepared.ConversationKeyVersion,
                    ConversationId = conversationId.Replace(':', '-'),
                    EncodedEvent = ev,
                },
                prepared.ConversationKeyVersion
            );
        }

        [Fact]
        public async Task HappyPathColdCacheSendAndDecrypt()
        {
            using var alice = new TestParty("100", "1");
            using var bob = new TestParty("200", "1");
            bob.Chat.SetCacheKeys(true);
            var (rec, ver) = MakeKeyRecord(bob, new[] { alice, bob }, "100:200");

            var calls = new List<string>();
            alice.Chat.ResolvePublicKeys = _ => Task.FromResult(PkMap(bob));
            alice.Chat.ResolveConversationKeys = (convId, versions) =>
            {
                calls.Add($"{convId}:{versions.Count}");
                return Task.FromResult<IReadOnlyList<ConversationKeyRecord>?>(new[] { rec });
            };

            var sent1 = await alice.Chat.EncryptMessageAsync(
                new EncryptMessageParams("100:200", "hello from dotnet"));
            Assert.Equal(ver, sent1.ConversationKeyVersion);
            Assert.Equal(new[] { "100-200:0" }, calls);

            var sent2 = await alice.Chat.EncryptMessageAsync(
                new EncryptMessageParams("100-200", "cached"));
            Assert.Equal(ver, sent2.ConversationKeyVersion);
            Assert.Single(calls);

            bob.Chat.AddPublicKeys(PkMap(alice));
            var dec = bob.Chat.DecryptEvents(new DecryptEventsParams(new[] { sent1.EventB64 }));
            Assert.Empty(dec.Errors);
            Assert.Single(dec.Events);
        }

        [Fact]
        public async Task KeyVersionsChunkingAnd200WithErrors()
        {
            using var alice = new TestParty("100", "1");
            var batches = new List<int>();
            alice.Chat.ResolveConversationKeys = (convId, versions) =>
            {
                Assert.Equal("100-200", convId);
                batches.Add(versions.Count);
                return Task.FromResult<IReadOnlyList<ConversationKeyRecord>?>(Array.Empty<ConversationKeyRecord>());
            };

            var versions = Enumerable.Range(1001, 22).Select(i => i.ToString()).ToArray();
            var res = await alice.Chat.RefreshConversationKeysAsync("100:200", versions);
            Assert.Empty(res.Errors);
            Assert.Null(res.ConversationKeys.LatestVersion);
            Assert.Equal(new[] { 20, 2 }, batches);

            var ex = await Assert.ThrowsAsync<ChatXdkException>(
                () => alice.Chat.RefreshConversationKeysAsync("100-200", new[] { "0" }));
            Assert.Equal(ChatXdkErrorKind.InvalidInput, ex.Kind);

            var empty = alice.Chat.AddConversationKeysJson(
                "{\"errors\":[{\"type\":\"https://api.x.com/2/problems/resource-not-found\"}]}");
            Assert.Empty(empty.Errors);
            Assert.Null(empty.ConversationKeys.LatestVersion);
        }

        [Fact]
        public void TamperedOrMismatchedEncodedEventRejected()
        {
            using var alice = new TestParty("100", "1");
            using var bob = new TestParty("200", "1");
            alice.Chat.AddPublicKeys(PkMap(bob));
            var (rec, _) = MakeKeyRecord(bob, new[] { alice, bob }, "100:200");

            var raw = Convert.FromBase64String(rec.EncodedEvent);
            raw[raw.Length - 5] ^= 0xFF;
            var tampered = new ConversationKeyRecord
            {
                KeyVersion = rec.KeyVersion,
                ConversationId = rec.ConversationId,
                EncodedEvent = Convert.ToBase64String(raw),
            };
            var wrongVer = new ConversationKeyRecord
            {
                KeyVersion = "999999",
                ConversationId = rec.ConversationId,
                EncodedEvent = rec.EncodedEvent,
            };
            var wrongConv = new ConversationKeyRecord
            {
                KeyVersion = rec.KeyVersion,
                ConversationId = "100-300",
                EncodedEvent = rec.EncodedEvent,
            };

            var added = alice.Chat.AddConversationKeys(new[] { tampered, wrongVer, wrongConv });
            Assert.Equal(3, added.Errors.Count);
            Assert.Null(added.ConversationKeys.LatestVersion);

            var ex = Assert.Throws<ChatXdkException>(
                () => alice.Chat.EncryptMessage(new EncryptMessageParams("100-200", "blocked")));
            Assert.Equal(ChatXdkErrorKind.InvalidState, ex.Kind);
        }

        [Fact]
        public async Task RecoverSendBothProblemsAndDecryptMissingKeyHook()
        {
            using var alice = new TestParty("100", "1");
            using var bobV1 = new TestParty("200", "1");
            using var bobV2 = new TestParty("200", "2");
            alice.Chat.AddPublicKeys(PkMap(bobV1));

            var (rec1, _) = MakeKeyRecord(bobV1, new[] { alice, bobV1 }, "100:200");
            await Task.Delay(5);
            var (rec2, ver2) = MakeKeyRecord(bobV1, new[] { alice, bobV1 }, "100:200");

            alice.Chat.AddConversationKeys(new[] { rec1 });
            alice.Chat.ResolveConversationKeys = (_, _) =>
                Task.FromResult<IReadOnlyList<ConversationKeyRecord>?>(new[] { rec2 });

            var recov1 = await alice.Chat.RecoverSendAsync(new RecoverSendParams(
                "100-200", "https://api.x.com/2/problems/conversation-key-out-of-date"));
            Assert.Equal(SendRecoveryAction.Reencrypt, recov1.Action);
            Assert.Equal(ver2, recov1.ConversationKeyVersion);

            var retried = alice.Chat.EncryptMessage(new EncryptMessageParams("100-200", "retried"));
            Assert.Equal(ver2, retried.ConversationKeyVersion);

            alice.Chat.ResolvePublicKeys = _ => Task.FromResult(PkMap(alice, bobV2));
            var recov2 = await alice.Chat.RecoverSendAsync(new RecoverSendParams(
                "100-200", "https://api.x.com/2/problems/recipient-key-changed")
            {
                ConversationKeyVersion = "9000000000002",
            });
            Assert.Equal(SendRecoveryAction.RotateKey, recov2.Action);
            Assert.NotNull(recov2.KeyChange);
            Assert.Equal("9000000000002", recov2.ConversationKeyVersion);
            Assert.Equal(32, recov2.KeyChange!.ConversationKey.Length);

            var after = alice.Chat.EncryptMessage(new EncryptMessageParams("100-200", "after rotate"));
            Assert.Equal("9000000000002", after.ConversationKeyVersion);

            bobV2.Chat.AddPublicKeys(PkMap(alice));
            var kcEvent = DeliveredAction(
                recov2.KeyChange.ActionSignatures[0], "100", "100:200", EnforcedSequence);
            bobV2.Chat.ResolveConversationKeys = (cid, vers) =>
            {
                if (vers.Count == 1 && vers[0] == "9000000000002")
                {
                    return Task.FromResult<IReadOnlyList<ConversationKeyRecord>?>(new[]
                    {
                        new ConversationKeyRecord
                        {
                            KeyVersion = "9000000000002",
                            ConversationId = cid,
                            EncodedEvent = kcEvent,
                        },
                    });
                }
                return Task.FromResult<IReadOnlyList<ConversationKeyRecord>?>(
                    Array.Empty<ConversationKeyRecord>());
            };

            var dec = await bobV2.Chat.DecryptEventsAsync(new DecryptEventsParams(new[] { after.EventB64 }));
            Assert.Empty(dec.Errors);
            Assert.Single(dec.Events);
        }
    }
}
