using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using ChatXdk;

namespace ChatBot.Net472
{
    /// <summary>
    /// End-to-end .NET Framework 4.7.2 console sample using XDevPlatform.ChatXdk.
    ///
    /// Modes:
    ///   ChatBot.Net472.exe --self-test
    ///       Offline two-party round-trip (keys, conversation key change, message,
    ///       media encrypt/decrypt, signature verification) with no network calls.
    ///
    ///   ChatBot.Net472.exe
    ///       Sends and reads back an encrypted X Chat message against a live test
    ///       account using X_ACCESS_TOKEN and CHAT_CONVERSATION_ID (or
    ///       CHAT_RECIPIENT_USER_ID), unlocking keys via CHAT_PIN (Juicebox) or
    ///       CHAT_PRIVATE_KEYS_B64 + CHAT_SIGNING_KEY_VERSION.
    /// </summary>
    internal static class Program
    {
        private static readonly JsonSerializerOptions JsonOpts = new JsonSerializerOptions();

        public static int Main(string[] args)
        {
            // Required on older Windows / legacy .NET Framework configs so HTTPS
            // requests to api.x.com negotiate TLS 1.2 (or OS default TLS 1.2/1.3).
            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;

            try
            {
                if (args.Length > 0 && string.Equals(args[0], "--self-test", StringComparison.OrdinalIgnoreCase))
                {
                    RunSelfTest();
                    return 0;
                }

                RunEndToEndAsync().GetAwaiter().GetResult();
                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"Error: {ex.Message}");
                return 1;
            }
        }

        private static void RunSelfTest()
        {
            const string aliceId = "9001";
            const string bobId = "9002";
            const string keyVersion = "1";

            using (var alice = new Chat())
            using (var bob = new Chat())
            {
                var aliceReg = alice.GenerateKeypairs().PublicKey;
                var bobReg = bob.GenerateKeypairs().PublicKey;

                alice.SetIdentity(new SetIdentityParams(aliceId, keyVersion));
                alice.SetCacheKeys(true);
                bob.SetIdentity(new SetIdentityParams(bobId, keyVersion));
                bob.SetCacheKeys(true);

                // Verify key bindings
                if (!bob.VerifyKeyBinding(aliceReg.PublicKey, aliceReg.SigningPublicKey, aliceReg.IdentityPublicKeySignature))
                    throw new InvalidOperationException("Alice key binding failed verification");

                // Store each other's public keys
                alice.AddPublicKeys(new Dictionary<string, IReadOnlyList<PublicKeyRecord>>
                {
                    [aliceId] = new[] { ToRecord(keyVersion, aliceReg) },
                    [bobId] = new[] { ToRecord(keyVersion, bobReg) },
                });
                bob.AddPublicKeys(new Dictionary<string, IReadOnlyList<PublicKeyRecord>>
                {
                    [aliceId] = new[] { ToRecord(keyVersion, aliceReg) },
                    [bobId] = new[] { ToRecord(keyVersion, bobReg) },
                });

                // 1:1 conversation key wrap & unwrap
                var keyChange = alice.PrepareConversationKeyChange(
                    new ConversationKeyChangeParams { ConversationId = bobId });
                var bobKeyEntry = keyChange.ConversationParticipantKeys.Single(k => k.UserId == bobId);
                var unwrapped = bob.DecryptConversationKey(bobKeyEntry.EncryptedConversationKey);
                if (!unwrapped.SequenceEqual(keyChange.ConversationKey))
                    throw new InvalidOperationException("Unwrapped conversation key mismatch");

                // Encrypt and decrypt a message
                const string messageText = "Hello from .NET Framework 4.7.2!";
                var mediaPlaintext = Encoding.UTF8.GetBytes("sample attachment payload");
                var encryptedSize = (long)ChatXdkUtilities.EncryptedFileSize((ulong)mediaPlaintext.Length);
                var payload = alice.EncryptMessage(new EncryptMessageParams(keyChange.ConversationId, messageText)
                {
                    Attachments = new[]
                    {
                        AttachmentDescriptor.Media("sample-media-1", 100, 100, encryptedSize, "hello.txt", 5),
                    },
                });

                var convKeys = new Dictionary<string, byte[]>
                {
                    [keyChange.ConversationKeyVersion] = unwrapped,
                };
                var decrypted = bob.DecryptEvent(new DecryptEventParams(payload.EventB64, convKeys));
                var readText = decrypted.GetProperty("content").GetProperty("text").GetString();
                if (!string.Equals(readText, messageText, StringComparison.Ordinal))
                    throw new InvalidOperationException($"Decrypted text mismatch: '{readText}'");

                // Encrypt and decrypt the attached media file
                var encryptedMedia = alice.EncryptFile(new EncryptFileParams(mediaPlaintext, payload.EventB64, "sample-media-1"));
                var decryptedMedia = bob.DecryptFile(new DecryptFileParams(encryptedMedia, payload.EventB64, convKeys, "sample-media-1"));
                if (!decryptedMedia.SequenceEqual(mediaPlaintext))
                    throw new InvalidOperationException("Decrypted media mismatch");

                Console.WriteLine(
                    $"net472 self-test passed (process={(IntPtr.Size == 8 ? "x64" : "x86")}, "
                    + $"message_id={payload.MessageId}, xdk_version={payload.XdkVersion})");
            }
        }

        private static async Task RunEndToEndAsync()
        {
            var accessToken = Environment.GetEnvironmentVariable("X_ACCESS_TOKEN");
            var conversationId = Environment.GetEnvironmentVariable("CHAT_CONVERSATION_ID");
            var recipientId = Environment.GetEnvironmentVariable("CHAT_RECIPIENT_USER_ID");
            var baseUrl = (Environment.GetEnvironmentVariable("X_API_BASE_URL") ?? "https://api.x.com").TrimEnd('/');
            var text = Environment.GetEnvironmentVariable("CHAT_MESSAGE") ?? "Hello from .NET Framework 4.7.2!";

            if (string.IsNullOrEmpty(accessToken))
                throw new InvalidOperationException("Set X_ACCESS_TOKEN (OAuth 2.0 user token with dm.read, dm.write, users.read).");
            if (string.IsNullOrEmpty(conversationId) && string.IsNullOrEmpty(recipientId))
                throw new InvalidOperationException("Set CHAT_CONVERSATION_ID or CHAT_RECIPIENT_USER_ID.");

            using (var http = new HttpClient())
            {
                http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);

                var me = await GetJsonAsync(http, $"{baseUrl}/2/users/me");
                var myUserId = me.GetProperty("data").GetProperty("id").GetString()!;

                using (var chat = await CreateUnlockedChatAsync(http, baseUrl, myUserId))
                {
                    chat.SetCacheKeys(true);
                    chat.ResolvePublicKeys = async userIds =>
                    {
                        var result = new Dictionary<string, IReadOnlyList<PublicKeyRecord>>();
                        foreach (var uid in userIds)
                        {
                            var pk = await GetJsonAsync(http, $"{baseUrl}/2/users/{Uri.EscapeDataString(uid)}/public_keys");
                            var data = pk.GetProperty("data");
                            result[uid] = data.ValueKind == JsonValueKind.Array
                                ? data.Deserialize<List<PublicKeyRecord>>(JsonOpts)!
                                : new List<PublicKeyRecord> { data.Deserialize<PublicKeyRecord>(JsonOpts)! };
                        }
                        return result;
                    };

                    var targetPathId = !string.IsNullOrEmpty(conversationId)
                        ? conversationId!.Replace(':', '-')
                        : recipientId!;

                    // 1. Read existing conversation events to populate cached keys
                    var eventsResp = await GetJsonAsync(http, $"{baseUrl}/2/chat/conversations/{Uri.EscapeDataString(targetPathId)}/events?max_results=50");
                    var rawEvents = CollectRawEvents(eventsResp);
                    var initial = await chat.DecryptEventsAsync(new DecryptEventsParams(rawEvents));

                    var canonicalConvId = conversationId;
                    if (initial.ConversationKeys.LatestVersion == null)
                    {
                        // Initialize conversation keys for a new or unrotated 1:1
                        var prepared = await chat.PrepareConversationKeyChangeAsync(
                            new ConversationKeyChangeParams { ConversationId = targetPathId });
                        await PostJsonAsync(http, $"{baseUrl}/2/chat/conversations/{Uri.EscapeDataString(targetPathId)}/keys", new
                        {
                            conversation_key_version = prepared.ConversationKeyVersion,
                            conversation_participant_keys = prepared.ConversationParticipantKeys,
                            action_signatures = prepared.ActionSignatures,
                        });
                        canonicalConvId = prepared.ConversationId;
                    }
                    else if (string.IsNullOrEmpty(canonicalConvId))
                    {
                        canonicalConvId = initial.ConversationKeys.LatestVersions.Keys.First();
                    }

                    // 2. Encrypt and send message
                    var payload = chat.EncryptMessage(new EncryptMessageParams(canonicalConvId!, text));
                    await PostJsonAsync(
                        http,
                        $"{baseUrl}/2/chat/conversations/{Uri.EscapeDataString(canonicalConvId!.Replace(':', '-'))}/messages",
                        new Dictionary<string, string>
                        {
                            ["message_id"] = payload.MessageId,
                            ["encoded_message_create_event"] = payload.EncodedMessageCreateEvent,
                            ["encoded_message_event_signature"] = payload.EncodedMessageEventSignature,
                            ["xdk_version"] = payload.XdkVersion,
                        });
                    Console.WriteLine($"Sent encrypted message id={payload.MessageId} (sig v{payload.SignatureInfo.SignatureVersion})");

                    // 3. Read back and decrypt the latest page to confirm end-to-end round-trip
                    var afterResp = await GetJsonAsync(
                        http,
                        $"{baseUrl}/2/chat/conversations/{Uri.EscapeDataString(canonicalConvId.Replace(':', '-'))}/events?max_results=20");
                    var afterBatch = await chat.DecryptEventsAsync(new DecryptEventsParams(CollectRawEvents(afterResp)));
                    foreach (var item in afterBatch.Events)
                    {
                        if (item.Event.TryGetProperty("type", out var t) && t.GetString() == "Message"
                            && item.Event.TryGetProperty("content", out var content)
                            && content.TryGetProperty("text", out var msgText))
                        {
                            var id = item.Event.TryGetProperty("message_id", out var mid) ? mid.GetString() : "";
                            Console.WriteLine($"Decrypted message id={id}: {msgText.GetString()}");
                        }
                    }
                }
            }
        }

        private static async Task<Chat> CreateUnlockedChatAsync(HttpClient http, string baseUrl, string myUserId)
        {
            var privateKeysB64 = Environment.GetEnvironmentVariable("CHAT_PRIVATE_KEYS_B64");
            var signingKeyVersion = Environment.GetEnvironmentVariable("CHAT_SIGNING_KEY_VERSION");
            var pinText = Environment.GetEnvironmentVariable("CHAT_PIN");

            if (!string.IsNullOrEmpty(privateKeysB64))
            {
                if (string.IsNullOrEmpty(signingKeyVersion))
                    throw new InvalidOperationException("Set CHAT_SIGNING_KEY_VERSION alongside CHAT_PRIVATE_KEYS_B64.");

                var chat = new Chat();
                var keyBytes = Convert.FromBase64String(privateKeysB64);
                try
                {
                    chat.ImportKeys(new ImportKeysParams(keyBytes) { SigningKeyVersion = signingKeyVersion });
                }
                finally
                {
                    Array.Clear(keyBytes, 0, keyBytes.Length);
                }
                chat.SetIdentity(new SetIdentityParams(myUserId, signingKeyVersion));
                return chat;
            }

            if (!string.IsNullOrEmpty(pinText))
            {
                var pk = await GetJsonAsync(http, $"{baseUrl}/2/users/{Uri.EscapeDataString(myUserId)}/public_keys");
                var data = pk.GetProperty("data");
                var latest = data.ValueKind == JsonValueKind.Array ? data.EnumerateArray().Last() : data;
                var juiceboxConfig = latest.GetProperty("juicebox_config").GetRawText();
                var versionProp = latest.GetProperty("public_key_version");
                var version = versionProp.ValueKind == JsonValueKind.String
                    ? versionProp.GetString()!
                    : versionProp.GetRawText();

                var chat = new Chat(juiceboxConfig);
                var pinBytes = Encoding.UTF8.GetBytes(pinText);
                try
                {
                    await chat.UnlockAsync(pinBytes);
                }
                finally
                {
                    Array.Clear(pinBytes, 0, pinBytes.Length);
                }
                chat.SetIdentity(new SetIdentityParams(myUserId, version));
                return chat;
            }

            throw new InvalidOperationException(
                "Provide either CHAT_PIN (Juicebox PIN unlock) or CHAT_PRIVATE_KEYS_B64 + CHAT_SIGNING_KEY_VERSION.");
        }

        private static List<string> CollectRawEvents(JsonElement response)
        {
            var events = new List<string>();
            if (response.TryGetProperty("meta", out var meta)
                && meta.TryGetProperty("conversation_key_events", out var keyEvents)
                && keyEvents.ValueKind == JsonValueKind.Array)
            {
                foreach (var ev in keyEvents.EnumerateArray())
                    if (ev.TryGetProperty("encoded_event", out var b64) && b64.ValueKind == JsonValueKind.String)
                        events.Add(b64.GetString()!);
            }
            if (response.TryGetProperty("data", out var data) && data.ValueKind == JsonValueKind.Array)
            {
                foreach (var ev in data.EnumerateArray())
                    if (ev.TryGetProperty("encoded_event", out var b64) && b64.ValueKind == JsonValueKind.String)
                        events.Add(b64.GetString()!);
            }
            return events;
        }

        private static PublicKeyRecord ToRecord(string version, PublicKeyRegistration reg) => new PublicKeyRecord
        {
            PublicKeyVersion = version,
            PublicKey = reg.PublicKey,
            SigningPublicKey = reg.SigningPublicKey,
            IdentityPublicKeySignature = reg.IdentityPublicKeySignature,
        };

        private static async Task<JsonElement> GetJsonAsync(HttpClient http, string url)
        {
            using (var resp = await http.GetAsync(url))
            {
                resp.EnsureSuccessStatusCode();
                var body = await resp.Content.ReadAsStringAsync();
                using (var doc = JsonDocument.Parse(body))
                    return doc.RootElement.Clone();
            }
        }

        private static async Task<JsonElement> PostJsonAsync(HttpClient http, string url, object payload)
        {
            var json = JsonSerializer.Serialize(payload, JsonOpts);
            using (var content = new StringContent(json, Encoding.UTF8, "application/json"))
            using (var resp = await http.PostAsync(url, content))
            {
                resp.EnsureSuccessStatusCode();
                var body = await resp.Content.ReadAsStringAsync();
                if (string.IsNullOrEmpty(body))
                    return default;
                using (var doc = JsonDocument.Parse(body))
                    return doc.RootElement.Clone();
            }
        }
    }
}
