using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ChatXdk;

namespace DotnetParity
{
    internal static class Program
    {
        private const string ClientAppId = "900001";

        public static int Main(string[] args)
        {
            if (args.Length == 1 && args[0] == "live-worker")
            {
                RunLiveWorker();
                return 0;
            }
            if (args.Length == 2 && args[0] == "write")
            {
                WriteBundle(args[1]);
                return 0;
            }
            if (args.Length == 2 && args[0] == "verify")
            {
                VerifyBundle(args[1]);
                return 0;
            }
            Console.Error.WriteLine("Usage: DotnetParity <write|verify> <path> | live-worker");
            return 2;
        }

        private static byte[] B64Decode(string s)
        {
            int rem = s.Length % 4;
            if (rem != 0) s += new string('=', 4 - rem);
            return Convert.FromBase64String(s);
        }

        private static byte[] ThriftString(ushort fieldId, string value)
        {
            byte[] raw = Encoding.UTF8.GetBytes(value);
            byte[] buf = new byte[7 + raw.Length];
            buf[0] = 0x0b;
            BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(1, 2), fieldId);
            BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(3, 4), (uint)raw.Length);
            raw.CopyTo(buf, 7);
            return buf;
        }

        private static byte[] ThriftStruct(ushort fieldId, byte[] body)
        {
            byte[] buf = new byte[3 + body.Length];
            buf[0] = 0x0c;
            BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(1, 2), fieldId);
            body.CopyTo(buf, 3);
            return buf;
        }

        private static byte[] Concat(params byte[][] parts)
        {
            int total = 0;
            foreach (var p in parts) total += p.Length;
            byte[] res = new byte[total];
            int offset = 0;
            foreach (var p in parts)
            {
                p.CopyTo(res, offset);
                offset += p.Length;
            }
            return res;
        }

        private static string DeliverSend(string eventB64, string seq)
        {
            return Convert.ToBase64String(Concat(ThriftString(1, seq), B64Decode(eventB64)));
        }

        private static byte[] EncodeSig(MessageEventSignature sig)
        {
            var parts = new List<byte[]>();
            if (!string.IsNullOrEmpty(sig.Signature)) parts.Add(ThriftString(1, sig.Signature));
            if (!string.IsNullOrEmpty(sig.PublicKeyVersion)) parts.Add(ThriftString(2, sig.PublicKeyVersion));
            if (!string.IsNullOrEmpty(sig.SignatureVersion)) parts.Add(ThriftString(3, sig.SignatureVersion));
            if (sig.ThirdPartyAppSignature != null)
            {
                var a = sig.ThirdPartyAppSignature;
                var inner = new List<byte[]>();
                if (!string.IsNullOrEmpty(a.ClientApplicationId)) inner.Add(ThriftString(1, a.ClientApplicationId));
                if (!string.IsNullOrEmpty(a.OwnerUserId)) inner.Add(ThriftString(2, a.OwnerUserId));
                inner.Add(ThriftString(3, a.Signature));
                inner.Add(ThriftString(4, a.PublicKeyVersion));
                inner.Add(ThriftString(5, a.SignatureVersion));
                inner.Add(new byte[] { 0x00 });
                parts.Add(ThriftStruct(6, Concat(inner.ToArray())));
            }
            parts.Add(new byte[] { 0x00 });
            return Concat(parts.ToArray());
        }

        private static string DeliverAction(ActionSignature action, string senderId, string convId, string seq)
        {
            byte[] delivered = Concat(
                ThriftString(1, seq),
                ThriftString(2, action.MessageId),
                ThriftString(3, senderId),
                ThriftString(4, convId),
                ThriftString(6, "1700000000000"),
                ThriftStruct(7, B64Decode(action.EncodedMessageEventDetail)),
                ThriftStruct(9, EncodeSig(action.MessageEventSignature)),
                new byte[] { 0x00 }
            );
            return Convert.ToBase64String(delivered);
        }

        private static PublicKeyRecord ParsePublicKeyRecord(JsonElement el)
        {
            List<ConnectedApp>? apps = null;
            if (el.TryGetProperty("connected_apps", out var caEl) && caEl.ValueKind == JsonValueKind.Array)
            {
                apps = new List<ConnectedApp>();
                foreach (var item in caEl.EnumerateArray())
                {
                    apps.Add(new ConnectedApp
                    {
                        ClientAppId = item.GetProperty("client_app_id").GetString() ?? "",
                        OwnerId = item.GetProperty("owner_id").GetString() ?? "",
                        PublicKey = item.GetProperty("public_key").GetString() ?? "",
                        PublicKeyVersion = item.GetProperty("public_key_version").GetString() ?? "",
                        SigningPublicKey = item.GetProperty("signing_public_key").GetString() ?? "",
                        IdentityPublicKeySignature = item.GetProperty("identity_public_key_signature").GetString() ?? "",
                    });
                }
            }
            return new PublicKeyRecord
            {
                PublicKeyVersion = el.GetProperty("public_key_version").GetString() ?? "",
                PublicKey = el.GetProperty("public_key").GetString() ?? "",
                SigningPublicKey = el.GetProperty("signing_public_key").GetString() ?? "",
                IdentityPublicKeySignature = el.GetProperty("identity_public_key_signature").GetString() ?? "",
                ConnectedApps = apps,
                ConnectedAppsVersion = el.TryGetProperty("connected_apps_version", out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null,
                ConnectedAppsBindingSignature = el.TryGetProperty("connected_apps_binding_signature", out var bs) && bs.ValueKind == JsonValueKind.String ? bs.GetString() : null,
            };
        }

        private static Dictionary<string, IReadOnlyList<PublicKeyRecord>> ParseRoster(JsonElement el)
        {
            var roster = new Dictionary<string, IReadOnlyList<PublicKeyRecord>>();
            foreach (var prop in el.EnumerateObject())
            {
                var list = new List<PublicKeyRecord>();
                foreach (var rec in prop.Value.EnumerateArray())
                {
                    list.Add(ParsePublicKeyRecord(rec));
                }
                roster[prop.Name] = list;
            }
            return roster;
        }

        private static void WriteBundle(string outPath)
        {
            using var alice = new Chat();
            using var bob = new Chat();
            using var appOwner = new Chat();

            var aliceReg = alice.GenerateKeypairs().PublicKey;
            alice.SetIdentity(new SetIdentityParams("1111", "1"));
            alice.SetCacheKeys(true);

            var bobReg = bob.GenerateKeypairs().PublicKey;
            bob.SetIdentity(new SetIdentityParams("2222", "1"));
            bob.SetCacheKeys(true);

            var appReg = appOwner.GenerateKeypairs().PublicKey;
            appOwner.SetIdentity(new SetIdentityParams("9999", "1") { ClientAppId = ClientAppId });
            appOwner.SetCacheKeys(true);

            var appEntry = new ConnectedApp
            {
                ClientAppId = ClientAppId,
                OwnerId = "9999",
                PublicKey = appReg.PublicKey,
                PublicKeyVersion = "1",
                SigningPublicKey = appReg.SigningPublicKey,
                IdentityPublicKeySignature = appReg.IdentityPublicKeySignature,
            };
            var aliceRec = new PublicKeyRecord
            {
                PublicKeyVersion = "1",
                PublicKey = aliceReg.PublicKey,
                SigningPublicKey = aliceReg.SigningPublicKey,
                IdentityPublicKeySignature = aliceReg.IdentityPublicKeySignature,
                ConnectedApps = new List<ConnectedApp> { appEntry },
            };
            var bobRec = new PublicKeyRecord
            {
                PublicKeyVersion = "1",
                PublicKey = bobReg.PublicKey,
                SigningPublicKey = bobReg.SigningPublicKey,
                IdentityPublicKeySignature = bobReg.IdentityPublicKeySignature,
            };
            var appRec = new PublicKeyRecord
            {
                PublicKeyVersion = "1",
                PublicKey = appReg.PublicKey,
                SigningPublicKey = appReg.SigningPublicKey,
                IdentityPublicKeySignature = appReg.IdentityPublicKeySignature,
            };

            var roster = new Dictionary<string, IReadOnlyList<PublicKeyRecord>>
            {
                ["1111"] = new[] { aliceRec },
                ["2222"] = new[] { bobRec },
                ["9999"] = new[] { appRec },
            };
            alice.AddPublicKeys(roster);
            bob.AddPublicKeys(roster);
            appOwner.AddPublicKeys(roster);

            var ck = alice.PrepareConversationKeyChange(new ConversationKeyChangeParams(new[]
            {
                new PublicKeyInput { UserId = "1111", IdentityPublicKey = aliceReg.PublicKey, PublicKeyVersion = "1", ConnectedApps = new[] { appEntry } },
                new PublicKeyInput { UserId = "2222", IdentityPublicKey = bobReg.PublicKey, PublicKeyVersion = "1" },
            }));
            string ckVer = ck.ConversationKeyVersion;
            string ckEv = DeliverAction(ck.ActionSignatures[0], "1111", "1111:2222", "90010");

            var appInit = appOwner.DecryptEvents(new DecryptEventsParams(new[] { ckEv }));
            if (appInit.Errors.Count > 0 || !appInit.ConversationKeys.Keys.ContainsKey(ckVer))
                throw new Exception(".NET appOwner failed initial CKCE decrypt");

            string directText = "Direct hello from dotnet-ffi café";
            var m1 = alice.EncryptMessage(new EncryptMessageParams("1111:2222", directText)
            {
                QuickReply = new QuickReply
                {
                    Request = new QuickReplyRequest
                    {
                        Options = new QuickReplyOptionsRequest
                        {
                            Id = "qr-dotnet",
                            Options = new[] { new QuickReplyOption { Id = "1", Label = "Yes" } },
                        },
                    },
                },
                Ctas = new[] { new CallToAction("Open", "https://x.com") },
            });
            string m1Ev = DeliverSend(m1.EventB64, "90011");
            string r1Ev = DeliverSend(alice.EncryptReply(new EncryptReplyParams("1111:2222", ".NET reply", m1Ev)).EventB64, "90012");
            string rx1Ev = DeliverSend(alice.EncryptAddReaction(new EncryptReactionParams(m1Ev, "🔥")).EventB64, "90013");
            string ed1Ev = DeliverSend(alice.EncryptEdit(new EncryptEditParams(m1Ev, "Edited from dotnet")).EventB64, "90014");
            string fw1Ev = DeliverSend(alice.EncryptForward(new EncryptForwardParams("1111:2222", "Forwarded from dotnet")).EventB64, "90015");
            string rd1Ev = DeliverAction(alice.PrepareMarkConversationRead(new MarkConversationReadParams("1111:2222", "90011") { SeenAtMsec = 1700000001000L }).ActionSignatures[0], "1111", "1111:2222", "90016");
            string ar1Ev = DeliverAction(alice.PrepareConversationArchive(new ConversationArchiveParams("1111:2222", true)).ActionSignatures[0], "1111", "1111:2222", "90017");
            string mu1Ev = DeliverAction(alice.PrepareConversationMute(new ConversationMuteParams("1111:2222", true)).ActionSignatures[0], "1111", "1111:1111", "90018");
            string tt1Ev = DeliverAction(alice.PrepareMessageTtlChange(new MessageTtlChangeParams("1111:2222", 60000L)).ActionSignatures[0], "1111", "1111:2222", "90019");
            string sc1Ev = DeliverAction(alice.PrepareScreenCapture(new ScreenCaptureParams("1111:2222", ScreenCaptureChange.BlockingEnabled)).ActionSignatures[0], "1111", "1111:2222", "90020");
            string dl1Ev = DeliverAction(alice.PrepareMessageDelete(new MessageDeleteParams("1111:2222", new[] { "90011" }, false)).ActionSignatures[0], "1111", "1111:2222", "90021");

            string appText = "Connected-app hello from dotnet-ffi";
            string am1Ev = DeliverSend(appOwner.EncryptMessage(new EncryptMessageParams("1111:2222", appText)).EventB64, "90030");
            string arAppEv = DeliverSend(appOwner.EncryptReply(new EncryptReplyParams("1111:2222", "Connected-app reply", am1Ev)).EventB64, "90031");
            string ardEv = DeliverAction(appOwner.PrepareMarkConversationRead(new MarkConversationReadParams("1111:2222", "90030") { SeenAtMsec = 1700000002000L }).ActionSignatures[0], "1111", "1111:2222", "90032");

            byte[] mediaPt = new byte[2048];
            for (int i = 0; i < mediaPt.Length; i++) mediaPt[i] = (byte)((i * 29 + 7) & 0xff);
            string mhk = "dotnet-interop-media-1";
            string mediaSha = Convert.ToBase64String(SHA256.HashData(mediaPt));
            var mm = alice.EncryptMessage(new EncryptMessageParams("1111:2222", "dotnet media")
            {
                Attachments = new[]
                {
                    AttachmentDescriptor.Media(
                        mhk,
                        100,
                        100,
                        (long)ChatXdkUtilities.EncryptedFileSize((ulong)mediaPt.Length),
                        "dotnet.bin",
                        5,
                        null,
                        mediaSha)
                },
            });
            string mmEv = DeliverSend(mm.EventB64, "90040");
            byte[] mediaEnc = alice.EncryptFile(new EncryptFileParams(mediaPt, mm.EventB64, mhk));
            byte[] standaloneKey = new byte[32];
            Array.Fill(standaloneKey, (byte)0x5A);
            byte[] standaloneEnc = alice.EncryptFileWithKey(new EncryptFileWithKeyParams(mediaPt, standaloneKey));

            string gid = "g77777";
            var gc = alice.PrepareGroupCreate(new GroupCreateParams(
                new[]
                {
                    new PublicKeyInput { UserId = "1111", IdentityPublicKey = aliceReg.PublicKey, PublicKeyVersion = "1" },
                    new PublicKeyInput { UserId = "2222", IdentityPublicKey = bobReg.PublicKey, PublicKeyVersion = "1" },
                },
                gid,
                new[] { "1111", "2222" },
                new[] { "1111" })
            { Title = ".NET Group" });
            var gEvents = new List<string>();
            for (int idx = 0; idx < gc.ActionSignatures.Count; idx++)
                gEvents.Add(DeliverAction(gc.ActionSignatures[idx], "1111", gid, (91000 + idx).ToString()));
            string gText = "Group hello from dotnet-ffi";
            gEvents.Add(DeliverSend(alice.EncryptMessage(new EncryptMessageParams(gid, gText)).EventB64, "91010"));

            bool gotInvalid = false;
            try { alice.SetIdentity(new SetIdentityParams("not-numeric", "1")); }
            catch (ChatXdkException ex) when (ex.Kind == ChatXdkErrorKind.InvalidInput) { gotInvalid = true; }
            if (!gotInvalid) throw new Exception("Expected InvalidInput on non-numeric userId");

            string signedPayload = "chat-xdk-dotnet-parity-payload-v1";
            byte[] sig = alice.Sign(Encoding.UTF8.GetBytes(signedPayload));

            ConversationParticipantKey? bobEntry = null;
            foreach (var k in ck.ConversationParticipantKeys)
            {
                if (k.UserId == "2222") { bobEntry = k; break; }
            }
            if (bobEntry == null) throw new Exception("Missing Bob participant key");
            byte[] eciesPt = bob.DecryptConversationKey(bobEntry.EncryptedConversationKey);

            var bundle = new Dictionary<string, object?>
            {
                ["producer"] = "dotnet-ffi",
                ["v1_send"] = true,
                ["alice_id"] = "1111",
                ["bob_id"] = "2222",
                ["app_owner_id"] = "9999",
                ["client_app_id"] = ClientAppId,
                ["key_version"] = "1",
                ["alice_private_keys_b64"] = Convert.ToBase64String(alice.ExportKeys()),
                ["bob_private_keys_b64"] = Convert.ToBase64String(bob.ExportKeys()),
                ["app_owner_private_keys_b64"] = Convert.ToBase64String(appOwner.ExportKeys()),
                ["alice_public_key_record"] = aliceRec,
                ["bob_public_key_record"] = bobRec,
                ["app_owner_public_key_record"] = appRec,
                ["conversation_id"] = "1111:2222",
                ["conversation_key_version"] = ckVer,
                ["conversation_key_b64"] = Convert.ToBase64String(eciesPt),
                ["ckce_event_b64"] = ckEv,
                ["direct_events"] = new[] { m1Ev, r1Ev, rx1Ev, ed1Ev, fw1Ev, rd1Ev, ar1Ev, mu1Ev, tt1Ev, sc1Ev, dl1Ev },
                ["direct_expected_text"] = directText,
                ["connected_app_events"] = new[] { am1Ev, arAppEv, ardEv },
                ["connected_app_expected_text"] = appText,
                ["media_event_b64"] = mmEv,
                ["media_hash_key"] = mhk,
                ["media_plaintext_b64"] = Convert.ToBase64String(mediaPt),
                ["media_encrypted_b64"] = Convert.ToBase64String(mediaEnc),
                ["standalone_key_b64"] = Convert.ToBase64String(standaloneKey),
                ["standalone_encrypted_b64"] = Convert.ToBase64String(standaloneEnc),
                ["group_id"] = gid,
                ["group_events"] = gEvents,
                ["group_expected_text"] = gText,
                ["ecies_plaintext_b64"] = Convert.ToBase64String(eciesPt),
                ["ecies_ciphertext_for_bob_b64"] = bobEntry.EncryptedConversationKey,
                ["secretbox_plaintext_b64"] = Convert.ToBase64String(Encoding.UTF8.GetBytes("dotnet-placeholder")),
                ["secretbox_ciphertext_b64"] = "",
                ["signed_payload_utf8"] = signedPayload,
                ["alice_signature_b64"] = Convert.ToBase64String(sig),
            };
            File.WriteAllText(outPath, JsonSerializer.Serialize(bundle, new JsonSerializerOptions { WriteIndented = true }));
            Console.WriteLine($".NET wrote parity bundle to {outPath}");
        }

        private static void VerifyBundle(string inPath)
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(inPath));
            var b = doc.RootElement;
            string producer = b.GetProperty("producer").GetString()!;
            string aliceId = b.GetProperty("alice_id").GetString()!;
            string bobId = b.GetProperty("bob_id").GetString()!;
            string appOwnerId = b.GetProperty("app_owner_id").GetString()!;
            string clientAppId = b.GetProperty("client_app_id").GetString()!;
            string keyVersion = b.GetProperty("key_version").GetString()!;

            var roster = new Dictionary<string, IReadOnlyList<PublicKeyRecord>>
            {
                [aliceId] = new[] { ParsePublicKeyRecord(b.GetProperty("alice_public_key_record")) },
                [bobId] = new[] { ParsePublicKeyRecord(b.GetProperty("bob_public_key_record")) },
                [appOwnerId] = new[] { ParsePublicKeyRecord(b.GetProperty("app_owner_public_key_record")) },
            };

            using var bob = new Chat();
            using var app = new Chat();
            using var fresh = new Chat();

            bob.ImportKeys(new ImportKeysParams(B64Decode(b.GetProperty("bob_private_keys_b64").GetString()!)) { SigningKeyVersion = keyVersion });
            bob.SetIdentity(new SetIdentityParams(bobId, keyVersion));
            bob.SetCacheKeys(true);
            bob.AddPublicKeys(roster);

            var events = new List<string> { b.GetProperty("ckce_event_b64").GetString()! };
            var directEvents = new List<string>();
            foreach (var e in b.GetProperty("direct_events").EnumerateArray()) { var s = e.GetString()!; events.Add(s); directEvents.Add(s); }
            foreach (var e in b.GetProperty("connected_app_events").EnumerateArray()) events.Add(e.GetString()!);
            events.Add(b.GetProperty("media_event_b64").GetString()!);

            var res = bob.DecryptEvents(new DecryptEventsParams(events));
            if (res.Errors.Count > 0) throw new Exception($".NET Bob failed decrypting {producer}: {JsonSerializer.Serialize(res.Errors)}");

            var keysMap = res.ConversationKeys.Keys;
            byte[] expectedKey = B64Decode(b.GetProperty("conversation_key_b64").GetString()!);
            string ckVer = b.GetProperty("conversation_key_version").GetString()!;
            if (!keysMap.TryGetValue(ckVer, out var actualKey) || !actualKey.AsSpan().SequenceEqual(expectedKey))
                throw new Exception($".NET conversation key mismatch for {producer}");

            var texts = new HashSet<string>();
            foreach (var item in res.Events)
            {
                var ev = item.Event;
                if (ev.TryGetProperty("type", out var tp) && tp.GetString() == "Message"
                    && ev.TryGetProperty("verified", out var vf) && vf.GetBoolean()
                    && ev.TryGetProperty("content", out var ct) && ct.TryGetProperty("text", out var tx) && tx.ValueKind == JsonValueKind.String)
                {
                    texts.Add(tx.GetString()!);
                }
            }
            if (!texts.Contains(b.GetProperty("direct_expected_text").GetString()!))
                throw new Exception($"Missing direct text from {producer}");
            if (!texts.Contains(b.GetProperty("connected_app_expected_text").GetString()!))
                throw new Exception($"Missing connected-app text from {producer}");

            byte[] mediaPt = B64Decode(b.GetProperty("media_plaintext_b64").GetString()!);
            byte[] decMedia = bob.DecryptFile(new DecryptFileParams(
                B64Decode(b.GetProperty("media_encrypted_b64").GetString()!),
                b.GetProperty("media_event_b64").GetString()!,
                keysMap,
                b.GetProperty("media_hash_key").GetString()!));
            if (!decMedia.AsSpan().SequenceEqual(mediaPt))
                throw new Exception($"Media decrypt mismatch from {producer}");

            byte[] decStandalone = bob.DecryptFileWithKey(new DecryptFileWithKeyParams(
                B64Decode(b.GetProperty("standalone_encrypted_b64").GetString()!),
                B64Decode(b.GetProperty("standalone_key_b64").GetString()!)));
            if (!decStandalone.AsSpan().SequenceEqual(mediaPt))
                throw new Exception($"Standalone file decrypt mismatch from {producer}");

            var groupEvents = new List<string>();
            foreach (var e in b.GetProperty("group_events").EnumerateArray()) groupEvents.Add(e.GetString()!);
            var gres = bob.DecryptEvents(new DecryptEventsParams(groupEvents));
            if (gres.Errors.Count > 0) throw new Exception($".NET group errors for {producer}: {JsonSerializer.Serialize(gres.Errors)}");
            var gtexts = new HashSet<string>();
            foreach (var item in gres.Events)
            {
                var ev = item.Event;
                if (ev.TryGetProperty("type", out var tp) && tp.GetString() == "Message"
                    && ev.TryGetProperty("content", out var ct) && ct.TryGetProperty("text", out var tx) && tx.ValueKind == JsonValueKind.String)
                {
                    gtexts.Add(tx.GetString()!);
                }
            }
            if (!gtexts.Contains(b.GetProperty("group_expected_text").GetString()!))
                throw new Exception($"Missing group text from {producer}");

            app.ImportKeys(new ImportKeysParams(B64Decode(b.GetProperty("app_owner_private_keys_b64").GetString()!)) { SigningKeyVersion = keyVersion });
            app.SetIdentity(new SetIdentityParams(appOwnerId, keyVersion) { ClientAppId = clientAppId });
            app.SetCacheKeys(true);
            app.AddPublicKeys(roster);
            var appRes = app.DecryptEvents(new DecryptEventsParams(new[] { b.GetProperty("ckce_event_b64").GetString()!, directEvents[0] }));
            if (appRes.Errors.Count > 0) throw new Exception($".NET connected-app errors for {producer}: {JsonSerializer.Serialize(appRes.Errors)}");

            bool threwVerify = false;
            try { fresh.DecryptEvent(new DecryptEventParams(directEvents[0], keysMap)); }
            catch (ChatXdkException ex) when (ex.Kind == ChatXdkErrorKind.Verification) { threwVerify = true; }
            if (!threwVerify) throw new Exception("Expected Verification exception without signing keys");

            bool sigOk = bob.Verify(
                b.GetProperty("alice_public_key_record").GetProperty("signing_public_key").GetString()!,
                B64Decode(b.GetProperty("alice_signature_b64").GetString()!),
                Encoding.UTF8.GetBytes(b.GetProperty("signed_payload_utf8").GetString()!));
            if (!sigOk) throw new Exception($"Signature verify failed for {producer}");

            Console.WriteLine($".NET verified bundle from '{producer}' cleanly");
        }

        private static string? OptStr(JsonElement el, string key) =>
            el.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

        private static List<string> StrList(JsonElement el, string key)
        {
            var res = new List<string>();
            if (el.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.Array)
                foreach (var item in v.EnumerateArray()) res.Add(item.GetString()!);
            return res;
        }

        private static void RunLiveWorker()
        {
            var chats = new Dictionary<string, Chat>();
            int nextId = 1;
            try
            {
                string? line;
                while ((line = Console.ReadLine()) != null)
                {
                    line = line.Trim();
                    if (line.Length == 0) continue;
                    try
                    {
                        using var doc = JsonDocument.Parse(line);
                        var req = doc.RootElement;
                        string op = req.GetProperty("op").GetString()!;
                        object? result = op switch
                        {
                            "create_chat" => HandleCreateChat(chats, ref nextId, req),
                            "close_chat" => HandleCloseChat(chats, req),
                            "add_public_keys" => HandleAddPublicKeys(chats, req),
                            "encrypted_file_size" => new Dictionary<string, object> { ["encrypted_size"] = ChatXdkUtilities.EncryptedFileSize((ulong)req.GetProperty("plaintext_size").GetInt64()) },
                            "prepare_conversation_key_change" => HandlePrepareCkce(chats, req),
                            "encrypt_message" => HandleEncryptMessage(chats, req),
                            "encrypt_file" => HandleEncryptFile(chats, req),
                            "decrypt_file" => HandleDecryptFile(chats, req),
                            "encrypt_reply" => new Dictionary<string, object>
                            {
                                ["request_body"] = chats[req.GetProperty("chat_id").GetString()!].EncryptReply(
                                    new EncryptReplyParams(req.GetProperty("conversation_id").GetString()!, req.GetProperty("text").GetString()!, req.GetProperty("reply_to_event").GetString()!)).RequestBody
                            },
                            "encrypt_reaction" => HandleEncryptReaction(chats, req),
                            "encrypt_edit" => new Dictionary<string, object>
                            {
                                ["request_body"] = chats[req.GetProperty("chat_id").GetString()!].EncryptEdit(
                                    new EncryptEditParams(req.GetProperty("target_event").GetString()!, req.GetProperty("text").GetString()!)).RequestBody
                            },
                            "prepare_message_delete" => new Dictionary<string, object>
                            {
                                ["request_body"] = chats[req.GetProperty("chat_id").GetString()!].PrepareMessageDelete(
                                    new MessageDeleteParams(req.GetProperty("conversation_id").GetString()!, StrList(req, "sequence_ids"), req.GetProperty("delete_for_all").GetBoolean()) { SenderId = OptStr(req, "sender_id") }).RequestBody
                            },
                            "prepare_conversation_archive" => new Dictionary<string, object>
                            {
                                ["request_body"] = chats[req.GetProperty("chat_id").GetString()!].PrepareConversationArchive(
                                    new ConversationArchiveParams(req.GetProperty("conversation_id").GetString()!, req.GetProperty("archived").GetBoolean()) { SenderId = OptStr(req, "sender_id") }).RequestBody
                            },
                            "prepare_message_ttl_change" => new Dictionary<string, object>
                            {
                                ["request_body"] = chats[req.GetProperty("chat_id").GetString()!].PrepareMessageTtlChange(
                                    new MessageTtlChangeParams(req.GetProperty("conversation_id").GetString()!, req.GetProperty("ttl_msec").GetInt64()) { SenderId = OptStr(req, "sender_id") }).RequestBody
                            },
                            "prepare_message_ttl_remove" => new Dictionary<string, object>
                            {
                                ["request_body"] = chats[req.GetProperty("chat_id").GetString()!].PrepareMessageTtlRemove(
                                    new MessageTtlRemoveParams(req.GetProperty("conversation_id").GetString()!) { SenderId = OptStr(req, "sender_id") }).RequestBody
                            },
                            "prepare_screen_capture" => new Dictionary<string, object>
                            {
                                ["request_body"] = chats[req.GetProperty("chat_id").GetString()!].PrepareScreenCapture(
                                    new ScreenCaptureParams(req.GetProperty("conversation_id").GetString()!, Enum.Parse<ScreenCaptureChange>(req.GetProperty("change").GetString()!)) { SenderId = OptStr(req, "sender_id") }).RequestBody
                            },
                            "prepare_conversation_mute" => new Dictionary<string, object>
                            {
                                ["request_body"] = chats[req.GetProperty("chat_id").GetString()!].PrepareConversationMute(
                                    new ConversationMuteParams(req.GetProperty("conversation_id").GetString()!, req.GetProperty("muted").GetBoolean()) { SenderId = OptStr(req, "sender_id") }).RequestBody
                            },
                            "prepare_mark_conversation_read" => new Dictionary<string, object>
                            {
                                ["request_body"] = chats[req.GetProperty("chat_id").GetString()!].PrepareMarkConversationRead(
                                    new MarkConversationReadParams(req.GetProperty("conversation_id").GetString()!, req.GetProperty("seen_until_sequence_id").GetString()!) { SenderId = OptStr(req, "sender_id") }).RequestBody
                            },
                            "prepare_conversation_delete" => new Dictionary<string, object>
                            {
                                ["request_body"] = chats[req.GetProperty("chat_id").GetString()!].PrepareConversationDelete(
                                    new ConversationDeleteParams(req.GetProperty("conversation_id").GetString()!) { SenderId = OptStr(req, "sender_id") }).RequestBody
                            },
                            "prepare_group_create" => HandleGroupCreate(chats, req),
                            "prepare_group_title_change" => HandleGroupTitle(chats, req),
                            "prepare_group_description_change" => HandleGroupDescription(chats, req),
                            "prepare_group_admins_add" => new Dictionary<string, object>
                            {
                                ["request_body"] = chats[req.GetProperty("chat_id").GetString()!].PrepareGroupAdminsAdd(
                                    new GroupAdminsAddParams(req.GetProperty("conversation_id").GetString()!, StrList(req, "user_ids")) { SenderId = OptStr(req, "sender_id") }).RequestBody
                            },
                            "prepare_group_admins_remove" => new Dictionary<string, object>
                            {
                                ["request_body"] = chats[req.GetProperty("chat_id").GetString()!].PrepareGroupAdminsRemove(
                                    new GroupAdminsRemoveParams(req.GetProperty("conversation_id").GetString()!, StrList(req, "user_ids")) { SenderId = OptStr(req, "sender_id") }).RequestBody
                            },
                            "prepare_group_invite_enable" => new Dictionary<string, object>
                            {
                                ["request_body"] = chats[req.GetProperty("chat_id").GetString()!].PrepareGroupInviteEnable(
                                    new GroupInviteEnableParams(req.GetProperty("conversation_id").GetString()!, req.GetProperty("invite_url").GetString()!) { SenderId = OptStr(req, "sender_id") }).RequestBody
                            },
                            "prepare_group_invite_disable" => new Dictionary<string, object>
                            {
                                ["request_body"] = chats[req.GetProperty("chat_id").GetString()!].PrepareGroupInviteDisable(
                                    new GroupInviteDisableParams(req.GetProperty("conversation_id").GetString()!) { SenderId = OptStr(req, "sender_id") }).RequestBody
                            },
                            "prepare_group_members_remove" => HandleGroupMembersRemove(chats, req),
                            "prepare_group_members_change" => HandleGroupMembersChange(chats, req),
                            "prepare_group_leave" => new Dictionary<string, object>
                            {
                                ["request_body"] = chats[req.GetProperty("chat_id").GetString()!].PrepareGroupLeave(
                                    new GroupLeaveParams(req.GetProperty("conversation_id").GetString()!) { SenderId = OptStr(req, "sender_id") }).RequestBody
                            },
                            "decrypt_events" => HandleDecryptEvents(chats, req),
                            "decrypt_event_strict" => HandleDecryptEventStrict(req),
                            _ => throw new Exception($"Unknown op: {op}")
                        };
                        Console.WriteLine(JsonSerializer.Serialize(new Dictionary<string, object?> { ["ok"] = true, ["result"] = result }));
                        Console.Out.Flush();
                    }
                    catch (Exception ex)
                    {
                        Console.WriteLine(JsonSerializer.Serialize(new Dictionary<string, object?> { ["ok"] = false, ["error"] = $"{ex.GetType().Name}: {ex.Message}" }));
                        Console.Out.Flush();
                    }
                }
            }
            finally
            {
                foreach (var c in chats.Values) c.Dispose();
            }
        }

        private static object HandleCreateChat(Dictionary<string, Chat> chats, ref int nextId, JsonElement req)
        {
            string cid = $"c{nextId++}";
            var chat = new Chat();
            bool rejectUnverified = !req.TryGetProperty("reject_unverified", out var ru) || ru.ValueKind != JsonValueKind.False;
            chat.SetRejectUnverified(rejectUnverified);
            chat.SetCacheKeys(true);
            Dictionary<string, string>? genPk = null;
            string? priv = OptStr(req, "private_keys_b64");
            string keyVer = req.GetProperty("key_version").GetString()!;
            if (priv != null)
            {
                chat.ImportKeys(new ImportKeysParams(B64Decode(priv)) { SigningKeyVersion = keyVer });
            }
            else
            {
                var reg = chat.GenerateKeypairs().PublicKey;
                genPk = new Dictionary<string, string>
                {
                    ["public_key"] = reg.PublicKey,
                    ["signing_public_key"] = reg.SigningPublicKey,
                    ["identity_public_key_signature"] = reg.IdentityPublicKeySignature,
                };
            }
            chat.SetIdentity(new SetIdentityParams(req.GetProperty("user_id").GetString()!, keyVer)
            {
                ClientAppId = OptStr(req, "client_app_id"),
            });
            if (req.TryGetProperty("public_keys", out var pks) && pks.ValueKind == JsonValueKind.Object)
                chat.AddPublicKeys(ParseRoster(pks));
            chats[cid] = chat;
            return new Dictionary<string, object?> { ["chat_id"] = cid, ["generated_public_key"] = genPk };
        }

        private static object HandleCloseChat(Dictionary<string, Chat> chats, JsonElement req)
        {
            string cid = req.GetProperty("chat_id").GetString()!;
            if (chats.Remove(cid, out var chat)) chat.Dispose();
            return new Dictionary<string, object>();
        }

        private static object HandleAddPublicKeys(Dictionary<string, Chat> chats, JsonElement req)
        {
            chats[req.GetProperty("chat_id").GetString()!].AddPublicKeys(ParseRoster(req.GetProperty("public_keys")));
            return new Dictionary<string, object>();
        }

        private static object HandlePrepareCkce(Dictionary<string, Chat> chats, JsonElement req)
        {
            var p = chats[req.GetProperty("chat_id").GetString()!].PrepareConversationKeyChange(new ConversationKeyChangeParams
            {
                ConversationId = OptStr(req, "conversation_id"),
                MemberIds = StrList(req, "member_ids"),
                SenderId = OptStr(req, "sender_id"),
            });
            return new Dictionary<string, object>
            {
                ["request_body"] = p.RequestBody,
                ["conversation_key_b64"] = Convert.ToBase64String(p.ConversationKey),
                ["conversation_key_version"] = p.ConversationKeyVersion,
            };
        }

        private static object HandleEncryptMessage(Dictionary<string, Chat> chats, JsonElement req)
        {
            List<AttachmentDescriptor>? atts = null;
            if (req.TryGetProperty("attachments", out var aEl) && aEl.ValueKind == JsonValueKind.Array)
            {
                atts = new List<AttachmentDescriptor>();
                foreach (var a in aEl.EnumerateArray())
                {
                    atts.Add(AttachmentDescriptor.Media(
                        a.GetProperty("media_hash_key").GetString()!,
                        a.GetProperty("width").GetInt64(),
                        a.GetProperty("height").GetInt64(),
                        a.GetProperty("filesize_bytes").GetInt64(),
                        a.GetProperty("filename").GetString()!,
                        a.TryGetProperty("media_type", out var mt) && mt.ValueKind == JsonValueKind.Number ? mt.GetInt32() : null,
                        null,
                        OptStr(a, "plaintext_sha256")));
                }
            }
            string? ckb64 = OptStr(req, "conversation_key_b64");
            var p = chats[req.GetProperty("chat_id").GetString()!].EncryptMessage(new EncryptMessageParams(
                req.GetProperty("conversation_id").GetString()!,
                req.GetProperty("text").GetString()!)
            {
                SenderId = OptStr(req, "sender_id"),
                Attachments = atts,
                ConversationKey = ckb64 != null ? B64Decode(ckb64) : null,
                ConversationKeyVersion = OptStr(req, "conversation_key_version"),
            });
            return new Dictionary<string, object> { ["request_body"] = p.RequestBody, ["event_b64"] = p.EventB64 };
        }

        private static object HandleEncryptFile(Dictionary<string, Chat> chats, JsonElement req)
        {
            byte[] enc = chats[req.GetProperty("chat_id").GetString()!].EncryptFile(new EncryptFileParams(
                B64Decode(req.GetProperty("plaintext_b64").GetString()!),
                req.GetProperty("event_b64").GetString()!,
                req.GetProperty("media_hash_key").GetString()!));
            return new Dictionary<string, object> { ["ciphertext_b64"] = Convert.ToBase64String(enc) };
        }

        private static object HandleDecryptFile(Dictionary<string, Chat> chats, JsonElement req)
        {
            var ckm = new Dictionary<string, byte[]>();
            if (req.TryGetProperty("conversation_keys", out var ckEl) && ckEl.ValueKind == JsonValueKind.Object)
                foreach (var prop in ckEl.EnumerateObject()) ckm[prop.Name] = B64Decode(prop.Value.GetString()!);
            byte[] dec = chats[req.GetProperty("chat_id").GetString()!].DecryptFile(new DecryptFileParams(
                B64Decode(req.GetProperty("ciphertext_b64").GetString()!),
                req.GetProperty("event_b64").GetString()!,
                ckm,
                req.GetProperty("media_hash_key").GetString()!));
            return new Dictionary<string, object> { ["plaintext_b64"] = Convert.ToBase64String(dec) };
        }

        private static object HandleEncryptReaction(Dictionary<string, Chat> chats, JsonElement req)
        {
            var c = chats[req.GetProperty("chat_id").GetString()!];
            var rp = new EncryptReactionParams(req.GetProperty("target_event").GetString()!, req.GetProperty("emoji").GetString()!);
            var p = req.GetProperty("add").GetBoolean() ? c.EncryptAddReaction(rp) : c.EncryptRemoveReaction(rp);
            return new Dictionary<string, object> { ["request_body"] = p.RequestBody };
        }

        private static object HandleGroupCreate(Dictionary<string, Chat> chats, JsonElement req)
        {
            var p = chats[req.GetProperty("chat_id").GetString()!].PrepareGroupCreate(new GroupCreateParams(
                req.GetProperty("conversation_id").GetString()!,
                StrList(req, "member_ids"),
                StrList(req, "admin_ids"))
            {
                Title = OptStr(req, "title"),
                SenderId = OptStr(req, "sender_id"),
            });
            return new Dictionary<string, object>
            {
                ["request_body"] = p.RequestBody,
                ["conversation_key_b64"] = Convert.ToBase64String(p.ConversationKey),
                ["conversation_key_version"] = p.ConversationKeyVersion,
            };
        }

        private static object HandleGroupTitle(Dictionary<string, Chat> chats, JsonElement req)
        {
            string? ckb64 = OptStr(req, "conversation_key_b64");
            var p = chats[req.GetProperty("chat_id").GetString()!].PrepareGroupTitleChange(new GroupTitleChangeParams(
                req.GetProperty("conversation_id").GetString()!,
                req.GetProperty("new_title").GetString()!)
            {
                SenderId = OptStr(req, "sender_id"),
                ConversationKey = ckb64 != null ? B64Decode(ckb64) : null,
                ConversationKeyVersion = OptStr(req, "conversation_key_version"),
            });
            return new Dictionary<string, object> { ["request_body"] = p.RequestBody };
        }

        private static object HandleGroupDescription(Dictionary<string, Chat> chats, JsonElement req)
        {
            string? ckb64 = OptStr(req, "conversation_key_b64");
            var p = chats[req.GetProperty("chat_id").GetString()!].PrepareGroupDescriptionChange(new GroupDescriptionChangeParams(
                req.GetProperty("conversation_id").GetString()!,
                req.GetProperty("new_description").GetString()!)
            {
                SenderId = OptStr(req, "sender_id"),
                ConversationKey = ckb64 != null ? B64Decode(ckb64) : null,
                ConversationKeyVersion = OptStr(req, "conversation_key_version"),
            });
            return new Dictionary<string, object> { ["request_body"] = p.RequestBody };
        }

        private static object HandleGroupMembersRemove(Dictionary<string, Chat> chats, JsonElement req)
        {
            var p = chats[req.GetProperty("chat_id").GetString()!].PrepareGroupMembersRemove(new GroupMembersRemoveParams(
                req.GetProperty("conversation_id").GetString()!,
                StrList(req, "user_ids"))
            {
                RemainingMemberIds = StrList(req, "remaining_member_ids"),
                Title = OptStr(req, "title"),
                Description = OptStr(req, "description"),
                SenderId = OptStr(req, "sender_id"),
            });
            return new Dictionary<string, object>
            {
                ["request_body"] = p.RequestBody,
                ["conversation_key_b64"] = Convert.ToBase64String(p.ConversationKey),
                ["conversation_key_version"] = p.ConversationKeyVersion,
            };
        }

        private static object HandleGroupMembersChange(Dictionary<string, Chat> chats, JsonElement req)
        {
            var p = chats[req.GetProperty("chat_id").GetString()!].PrepareGroupMembersChange(new GroupMembersChangeParams(
                req.GetProperty("conversation_id").GetString()!,
                StrList(req, "new_member_ids"),
                StrList(req, "current_member_ids"),
                StrList(req, "current_admin_ids"),
                StrList(req, "current_pending_member_ids"))
            {
                CurrentTitle = OptStr(req, "current_title"),
                CurrentDescription = OptStr(req, "current_description"),
                SenderId = OptStr(req, "sender_id"),
            });
            return new Dictionary<string, object>
            {
                ["request_body"] = p.RequestBody,
                ["conversation_key_b64"] = Convert.ToBase64String(p.ConversationKey),
                ["conversation_key_version"] = p.ConversationKeyVersion,
            };
        }

        private static object HandleDecryptEvents(Dictionary<string, Chat> chats, JsonElement req)
        {
            var res = chats[req.GetProperty("chat_id").GetString()!].DecryptEvents(new DecryptEventsParams(StrList(req, "events")));
            var keysB64 = new Dictionary<string, string>();
            foreach (var kv in res.ConversationKeys.Keys) keysB64[kv.Key] = Convert.ToBase64String(kv.Value);
            var evs = new List<Dictionary<string, object?>>();
            foreach (var item in res.Events)
                evs.Add(new Dictionary<string, object?> { ["event"] = item.Event, ["original_b64"] = item.OriginalB64 });
            return new Dictionary<string, object>
            {
                ["events"] = evs,
                ["conversation_keys"] = new Dictionary<string, object> { ["keys"] = keysB64 },
                ["unverified_key_changes"] = res.UnverifiedKeyChanges,
                ["undecryptable_key_changes"] = res.UndecryptableKeyChanges,
                ["errors"] = res.Errors,
            };
        }

        private static object HandleDecryptEventStrict(JsonElement req)
        {
            using var fresh = new Chat();
            fresh.SetRejectUnverified(true);
            Dictionary<string, byte[]>? ckm = null;
            if (req.TryGetProperty("conversation_keys", out var ckEl) && ckEl.ValueKind == JsonValueKind.Object)
            {
                ckm = new Dictionary<string, byte[]>();
                foreach (var prop in ckEl.EnumerateObject()) ckm[prop.Name] = B64Decode(prop.Value.GetString()!);
            }
            bool rejected = false;
            string? err = null;
            try
            {
                fresh.DecryptEvent(new DecryptEventParams(req.GetProperty("event_b64").GetString()!, ckm));
            }
            catch (ChatXdkException ex) when (ex.Kind == ChatXdkErrorKind.Verification)
            {
                rejected = true;
                err = ex.Message;
            }
            return new Dictionary<string, object?> { ["rejected"] = rejected, ["error"] = err };
        }
    }
}
