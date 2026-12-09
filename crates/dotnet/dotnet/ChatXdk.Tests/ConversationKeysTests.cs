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
            IReadOnlyList<TestParty> members,
            string conversationId)
        {
            var prepared = signer.Chat.PrepareConversationKeyChange(new ConversationKeyChangeParams(
                members.Select(m => m.PublicKey).ToList())
            {
                ConversationId = conversationId,
                SenderId = signer.UserId,
                SigningKeyVersion = signer.Version,
            });
            var ev = DeliveredAction(prepared.ActionSignatures[0], signer.UserId, conversationId, EnforcedSequence);
            return (new ConversationKeyRecord
            {
                KeyVersion = prepared.ConversationKeyVersion,
                ConversationId = conversationId,
                EncodedEvent = ev,
            }, prepared.ConversationKeyVersion);
        }

        [Fact]
        public async Task ColdCacheHookRestIdAndDecryptAutoFetch()
        {
            using var alice = new TestParty("100", "1");
            using var bob = new TestParty("200", "1");

            var (rec, kv) = MakeKeyRecord(bob, new[] { alice, bob }, "100:200");

            var aliceCalls = new List<string>();
            alice.Chat.ResolvePublicKeys = _ => Task.FromResult(PkMap(bob));
            alice.Chat.ResolveConversationKeys = (convId, versions) =>
            {
                aliceCalls.Add($"{convId}|{string.Join(",", versions)}");
                return Task.FromResult<IReadOnlyList<ConversationKeyRecord>?>(new[] { rec });
            };

            var sent1 = await alice.Chat.EncryptMessageAsync(new EncryptMessageParams("100:200", "hello from dotnet"));
            Assert.Equal(kv, sent1.ConversationKeyVersion);
            Assert.Equal(new[] { "100-200|" }, aliceCalls);

            await alice.Chat.EncryptMessageAsync(new EncryptMessageParams("100:200", "second hits cache"));
            Assert.Single(aliceCalls);

            var bobCalls = new List<string>();
            bob.Chat.ResolvePublicKeys = _ => Task.FromResult(PkMap(alice, bob));
            bob.Chat.ResolveConversationKeys = (convId, versions) =>
            {
                bobCalls.Add($"{convId}|{string.Join(",", versions)}");
                return Task.FromResult<IReadOnlyList<ConversationKeyRecord>?>(new[] { rec });
            };
            var dec = await bob.Chat.DecryptEventsAsync(new DecryptEventsParams(new[] { sent1.EventB64 }));
            Assert.Single(dec.Events);
            Assert.Equal("100:200", dec.Events[0].Event.GetProperty("conversation_id").GetString());
            Assert.Equal("hello from dotnet", dec.Events[0].Event.GetProperty("content").GetProperty("text").GetString());
            Assert.Equal(new[] { $"100-200|{kv}" }, bobCalls);
        }

        [Fact]
        public void RejectsTamperedConversationKeyEvent()
        {
            using var alice = new TestParty("100", "1");
            using var bob = new TestParty("200", "1");
            bob.Chat.SetCacheKeys(true);
            bob.Chat.AddPublicKeys(PkMap(alice));

            var (rec, kv) = MakeKeyRecord(alice, new[] { alice, bob }, "100:200");
            var raw = Convert.FromBase64String(rec.EncodedEvent);
            raw[raw.Length - 1] ^= 0xff;
            var tampered = new ConversationKeyRecord
            {
                KeyVersion = kv,
                ConversationId = "100:200",
                EncodedEvent = Convert.ToBase64String(raw),
            };

            Assert.Throws<ChatXdkException>(() => bob.Chat.AddConversationKeys(new[] { tampered }));
            Assert.Throws<ChatXdkException>(() => bob.Chat.EncryptMessage(new EncryptMessageParams("100:200", "must not use tampered key")));
        }

        [Fact]
        public async Task RecoverSendOutOfDateAndDowngradeRejection()
        {
            using var alice = new TestParty("100", "1");
            using var bob = new TestParty("200", "1");
            alice.Chat.SetCacheKeys(true);
            alice.Chat.AddPublicKeys(PkMap(alice, bob));

            var (rec1, _) = MakeKeyRecord(alice, new[] { alice, bob }, "100:200");
            await Task.Delay(5);
            var (rec2, kv2) = MakeKeyRecord(bob, new[] { alice, bob }, "100:200");
            alice.Chat.AddConversationKeys(new[] { rec1 });

            var latest = rec1;
            var recoveryCalls = new List<string>();
            alice.Chat.ResolveConversationKeys = (convId, versions) =>
            {
                recoveryCalls.Add($"{convId}|{string.Join(",", versions)}");
                return Task.FromResult<IReadOnlyList<ConversationKeyRecord>?>(new[] { latest });
            };

            await Assert.ThrowsAsync<ChatXdkException>(() => alice.Chat.RecoverSendAsync(
                new RecoverSendParams("100:200", SendProblem.ConversationKeyOutOfDate)));

            recoveryCalls.Clear();
            latest = rec2;
            var recovery = await alice.Chat.RecoverSendAsync(
                new RecoverSendParams("100:200", SendProblem.ConversationKeyOutOfDate));
            Assert.Equal(SendRecoveryAction.Reencrypt, recovery.Action);
            Assert.Equal(kv2, recovery.ConversationKeyVersion);
            Assert.Null(recovery.KeyChange);
            Assert.Equal(new[] { "100-200|" }, recoveryCalls);

            var resent = alice.Chat.EncryptMessage(new EncryptMessageParams("100:200", "reencrypted"));
            Assert.Equal(kv2, resent.ConversationKeyVersion);
        }

        [Fact]
        public async Task RecoverSendRecipientKeyChanged()
        {
            using var alice = new TestParty("100", "1");
            using var bobV1 = new TestParty("200", "1");
            using var bobV2 = new TestParty("200", "2");
            alice.Chat.SetCacheKeys(true);
            alice.Chat.AddPublicKeys(PkMap(alice, bobV1));

            var (rec1, _) = MakeKeyRecord(alice, new[] { alice, bobV1 }, "100:200");
            alice.Chat.AddConversationKeys(new[] { rec1 });

            var pkCalls = 0;
            alice.Chat.ResolvePublicKeys = _ =>
            {
                pkCalls++;
                return Task.FromResult(PkMap(alice, bobV2));
            };

            var recovery = await alice.Chat.RecoverSendAsync(
                new RecoverSendParams("100:200", SendProblem.RecipientKeyChanged)
                {
                    MemberIds = new[] { "100", "200" },
                });
            Assert.Equal(SendRecoveryAction.RotateKey, recovery.Action);
            Assert.NotNull(recovery.KeyChange);
            Assert.Equal(1, pkCalls);

            var afterRotation = alice.Chat.EncryptMessage(new EncryptMessageParams("100:200", "after rotation"));
            Assert.Equal(recovery.ConversationKeyVersion, afterRotation.ConversationKeyVersion);

            bobV2.Chat.SetCacheKeys(true);
            bobV2.Chat.AddPublicKeys(PkMap(alice));
            var changeEv = DeliveredAction(recovery.KeyChange!.ActionSignatures[0], alice.UserId, "100:200", EnforcedSequence);
            var dec = bobV2.Chat.DecryptEvents(new DecryptEventsParams(new[] { changeEv, afterRotation.EventB64 }));
            Assert.Equal(2, dec.Events.Count);
            Assert.Equal("after rotation", dec.Events[1].Event.GetProperty("content").GetProperty("text").GetString());

            // Recover from connected_app_keys_changed wraps key for newly authorized connected app on same version.
            using var appOwner = new TestParty("9200", "1");
            var bobV2WithApp = new PublicKeyRecord
            {
                PublicKeyVersion = bobV2.Record.PublicKeyVersion,
                PublicKey = bobV2.Record.PublicKey,
                SigningPublicKey = bobV2.Record.SigningPublicKey,
                IdentityPublicKeySignature = bobV2.Record.IdentityPublicKeySignature,
                ConnectedApps = new[]
                {
                    new ConnectedApp
                    {
                        ClientAppId = "app-recover",
                        OwnerId = appOwner.UserId,
                        PublicKeyVersion = appOwner.Record.PublicKeyVersion,
                        PublicKey = appOwner.Record.PublicKey,
                        SigningPublicKey = appOwner.Record.SigningPublicKey,
                        IdentityPublicKeySignature = appOwner.Record.IdentityPublicKeySignature,
                    },
                },
            };
            alice.Chat.ResolvePublicKeys = _ => Task.FromResult<IReadOnlyDictionary<string, IReadOnlyList<PublicKeyRecord>>>(
                new Dictionary<string, IReadOnlyList<PublicKeyRecord>>
                {
                    [alice.UserId] = new[] { alice.Record },
                    [bobV2.UserId] = new[] { bobV2WithApp },
                });
            var appRecovery = await alice.Chat.RecoverSendAsync(
                new RecoverSendParams("100:200", SendProblem.ConnectedAppKeysChanged));
            Assert.Equal(SendRecoveryAction.RotateKey, appRecovery.Action);
            Assert.NotNull(appRecovery.KeyChange);
            Assert.Single(appRecovery.KeyChange!.ConnectedAppConversationKeys);
            Assert.Equal(appOwner.UserId, appRecovery.KeyChange.ConnectedAppConversationKeys[0].UserId);
            var unwrapped = appOwner.Chat.DecryptConversationKey(
                appRecovery.KeyChange.ConnectedAppConversationKeys[0].EncryptedConversationKey);
            Assert.Equal(appRecovery.KeyChange.ConversationKey, unwrapped);
        }

        [Fact]
        public async Task RestoredAsyncWrappersFetchColdCacheWithRestAndGroupIds()
        {
            using var alice = new TestParty("100", "1");
            using var bob = new TestParty("200", "1");

            var (dmRec, dmKv) = MakeKeyRecord(bob, new[] { alice, bob }, "100:200");
            var (groupRec, groupKv) = MakeKeyRecord(bob, new[] { alice, bob }, "g900");
            alice.Chat.AddPublicKeys(PkMap(bob));

            var calls = new List<string>();
            alice.Chat.ResolveConversationKeys = (convId, versions) =>
            {
                calls.Add($"{convId}|{string.Join(",", versions)}");
                if (convId == "100-200")
                    return Task.FromResult<IReadOnlyList<ConversationKeyRecord>?>(new[] { dmRec });
                if (convId == "g900")
                    return Task.FromResult<IReadOnlyList<ConversationKeyRecord>?>(new[] { groupRec });
                return Task.FromResult<IReadOnlyList<ConversationKeyRecord>?>(Array.Empty<ConversationKeyRecord>());
            };

            void ResetCold()
            {
                calls.Clear();
                alice.Chat.SetCacheKeys(false);
                alice.Chat.SetCacheKeys(true);
            }

            var mediaMsg = await alice.Chat.EncryptMessageAsync(new EncryptMessageParams("100:200", "photo")
            {
                Attachments = new[] { AttachmentDescriptor.Media("photo", 4, 3, 16, "photo.jpg", mediaType: 1) },
            });
            Assert.Equal(dmKv, mediaMsg.ConversationKeyVersion);

            ResetCold();
            var fwd = await alice.Chat.EncryptForwardAsync(new EncryptForwardParams("100:200", "forwarded body"));
            Assert.Equal(dmKv, fwd.ConversationKeyVersion);
            Assert.Equal(new[] { "100-200|" }, calls);

            ResetCold();
            var reply = await alice.Chat.EncryptReplyAsync(new EncryptReplyParams("100:200", "reply body", replyToEvent: null)
            {
                ReplyToSequenceId = "seq-1",
            });
            Assert.Equal(dmKv, reply.ConversationKeyVersion);
            Assert.Equal(new[] { "100-200|" }, calls);

            ResetCold();
            var addReact = await alice.Chat.EncryptAddReactionAsync(new EncryptReactionParams(mediaMsg.EventB64, "👍")
            {
                TargetMessageSequenceId = "seq-1",
            });
            Assert.Equal(dmKv, addReact.ConversationKeyVersion);
            Assert.Equal(new[] { "100-200|" }, calls);

            ResetCold();
            var rmReact = await alice.Chat.EncryptRemoveReactionAsync(new EncryptReactionParams(targetEvent: null, "👍")
            {
                ConversationId = "100:200",
                TargetMessageSequenceId = "seq-1",
            });
            Assert.Equal(dmKv, rmReact.ConversationKeyVersion);
            Assert.Equal(new[] { "100-200|" }, calls);

            ResetCold();
            var edit = await alice.Chat.EncryptEditAsync(new EncryptEditParams(mediaMsg.EventB64, "edited")
            {
                TargetMessageSequenceId = "seq-1",
            });
            Assert.Equal(dmKv, edit.ConversationKeyVersion);
            Assert.Equal(new[] { "100-200|" }, calls);

            ResetCold();
            var fileCt = await alice.Chat.EncryptFileAsync(new EncryptFileParams(new byte[] { 1, 2, 3, 4 }, mediaMsg.EventB64, "photo"));
            Assert.NotEmpty(fileCt);
            Assert.Equal(new[] { "100-200|" }, calls);

            ResetCold();
            using (var enc = await alice.Chat.FileEncryptorAsync(new FileEncryptorParams(mediaMsg.EventB64, "photo")))
            {
                var p1 = enc.Push(new byte[] { 1, 2, 3, 4 });
                var p2 = enc.Finish();
                Assert.True(p1.Length + p2.Length > 0);
            }
            Assert.Equal(new[] { "100-200|" }, calls);

            ResetCold();
            var title = await alice.Chat.PrepareGroupTitleChangeAsync(new GroupTitleChangeParams("g900", "New Title"));
            Assert.NotEmpty(title.EncryptedValue);
            Assert.Equal(new[] { "g900|" }, calls);

            ResetCold();
            var desc = await alice.Chat.PrepareGroupDescriptionChangeAsync(new GroupDescriptionChangeParams("g900", "New Desc"));
            Assert.NotEmpty(desc.EncryptedValue);
            Assert.Equal(new[] { "g900|" }, calls);

            ResetCold();
            var avatar = await alice.Chat.PrepareGroupAvatarChangeAsync(
                new GroupAvatarChangeParams("g900", "https://ton.x.com/xchat_media/g900/avatar"));
            Assert.Single(avatar.ActionSignatures);
            Assert.Equal(new[] { "g900|" }, calls);

            // Warm cache does not re-invoke the hook.
            var groupMsg = await alice.Chat.EncryptMessageAsync(new EncryptMessageParams("g900", "group warm"));
            Assert.Equal(groupKv, groupMsg.ConversationKeyVersion);
            Assert.Single(calls);

            // Explicit conversation key bypasses the hook on a cold cache.
            ResetCold();
            var explicitReply = await alice.Chat.EncryptReplyAsync(new EncryptReplyParams("100:200", "explicit", replyToEvent: null)
            {
                ReplyToSequenceId = "seq-1",
                ConversationKey = new byte[32],
                ConversationKeyVersion = dmKv,
            });
            Assert.Equal(dmKv, explicitReply.ConversationKeyVersion);
            Assert.Empty(calls);

            // Bob's cold decrypt fetches "100-200" (REST) and "g900" (unchanged) while
            // verifying canonical "100:200" and "g900".
            var bobCalls = new List<string>();
            bob.Chat.AddPublicKeys(PkMap(alice, bob));
            bob.Chat.ResolveConversationKeys = (convId, versions) =>
            {
                bobCalls.Add($"{convId}|{string.Join(",", versions)}");
                if (convId == "g900")
                    return Task.FromResult<IReadOnlyList<ConversationKeyRecord>?>(new[] { groupRec });
                if (convId == "100-200")
                    return Task.FromResult<IReadOnlyList<ConversationKeyRecord>?>(new[] { dmRec });
                return Task.FromResult<IReadOnlyList<ConversationKeyRecord>?>(Array.Empty<ConversationKeyRecord>());
            };
            var bobDec = await bob.Chat.DecryptEventsAsync(
                new DecryptEventsParams(new[] { reply.EventB64, groupMsg.EventB64 }));
            Assert.Empty(bobDec.Errors);
            Assert.Equal(2, bobDec.Events.Count);
            Assert.Equal("100:200", bobDec.Events[0].Event.GetProperty("conversation_id").GetString());
            Assert.Equal("g900", bobDec.Events[1].Event.GetProperty("conversation_id").GetString());
            Assert.Equal(new[] { $"100-200|{dmKv}", $"g900|{groupKv}" }, bobCalls);

            // Bare recipient id + explicit SenderId override (without SetIdentity) passes "100-200".
            var exported = alice.Chat.ExportKeys();
            using var anon = new Chat();
            anon.ImportKeys(new ImportKeysParams(exported) { SigningKeyVersion = "1" });
            anon.AddPublicKeys(PkMap(alice, bob));
            var anonCalls = new List<string>();
            anon.ResolveConversationKeys = (convId, _) =>
            {
                anonCalls.Add(convId);
                return Task.FromResult<IReadOnlyList<ConversationKeyRecord>?>(
                    convId == "100-200" ? new[] { dmRec } : Array.Empty<ConversationKeyRecord>());
            };
            var sentOverride = await anon.EncryptMessageAsync(new EncryptMessageParams("200", "override")
            {
                SenderId = "100",
            });
            Assert.Equal(dmKv, sentOverride.ConversationKeyVersion);
            Assert.Equal(new[] { "100-200" }, anonCalls);

            // One bad fetched key record for g900 must not poison 100-200 in the same batch.
            var badGrp = new ConversationKeyRecord
            {
                KeyVersion = groupRec.KeyVersion,
                ConversationId = groupRec.ConversationId,
                EncodedEvent = "AAAA",
            };
            bob.Chat.SetCacheKeys(false);
            bob.Chat.SetCacheKeys(true);
            bob.Chat.ResolveConversationKeys = (convId, _) =>
            {
                if (convId == "100-200")
                    return Task.FromResult<IReadOnlyList<ConversationKeyRecord>?>(new[] { dmRec });
                if (convId == "g900")
                    return Task.FromResult<IReadOnlyList<ConversationKeyRecord>?>(new[] { badGrp });
                return Task.FromResult<IReadOnlyList<ConversationKeyRecord>?>(Array.Empty<ConversationKeyRecord>());
            };
            var isolated = await bob.Chat.DecryptEventsAsync(
                new DecryptEventsParams(new[] { reply.EventB64, groupMsg.EventB64 }));
            Assert.Single(isolated.Events);
            Assert.Equal("100:200", isolated.Events[0].Event.GetProperty("conversation_id").GetString());
            Assert.True(isolated.Errors.ContainsKey("1"));
        }
    }
}
