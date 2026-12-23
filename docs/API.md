# X Chat SDK API Reference

This document covers the full API across Rust, Python, JavaScript/WASM, Go (`github.com/xdevplatform/chat-xdk/go/chatxdk`), .NET (`ChatXdk` — [`crates/dotnet/README.md`](../crates/dotnet/README.md)), JVM (`com.x.chatxdk` — [`crates/jvm/README.md`](../crates/jvm/README.md); JNA to the same native library as .NET), Ruby (`ChatXdk` — [`crates/ruby/README.md`](../crates/ruby/README.md); Ruby FFI to the same native library as .NET and JVM), and PHP (`XDevPlatform\ChatXdk` — [`crates/php/README.md`](../crates/php/README.md); PHP `ext-ffi` to the same native library).

The JVM binding mirrors the .NET surface (JSON across the native boundary, same method names in `camelCase`). The Ruby binding uses `snake_case` methods and keyword-argument `*Params` classes over the same native library. The PHP binding uses `camelCase` methods, PHP 8.1+ named-argument `*Params` classes, and backed enums over the same native library. Tables below list Rust, JS, Python, Go, JVM, .NET, Ruby, and PHP. Go consumers: `go/chatxdk/README.md`.

**Key design principle**: Base64 is only at the edges (data from/to the X API). Between SDK methods, everything is raw bytes.

**FFI note (Go / .NET / JVM / Ruby / PHP)**: these bindings marshal arguments to the native library as a JSON params document, so the raw conversation key transits the FFI boundary base64-encoded inside an immutable string. Those intermediate string copies live in the host runtime (Go string / .NET `string` / Java `String` / Ruby `String` / PHP `string`) and cannot be zeroized by the caller. The decoded key copy on the Rust side is zeroized on drop.

---

## Unified API Reference

### Constructor & Config

| # | Method | Rust | JS | Python | Go | JVM | .NET | Ruby | PHP |
|---|--------|------|-----|--------|-----|------|------|------|-----|
| 1 | **new** | `Chat::new(config: JuiceboxConfig)`, `Chat::default()`, `ChatCore::new()` | `createChat({ juiceboxConfig?, getAuthToken? })` → `Promise<ChatWithJuicebox>`; from `@xdevplatform/chat-xdk-server`, `Promise<ServerChat>` (free with `free()`) | `Chat(config_json?: str)` | `New() *Chat`, `NewWithJuiceboxConfig(configJSON string) (*Chat, error)` (free with `Close()`) | `new Chat()`, `new Chat(String juiceboxConfigJson)` (free with `close()` / `try-with-resources`) | `new Chat()`, `new Chat(string juiceboxConfigJson)` (free with `Dispose()` / `using`) | `Chat.new(config_json = nil)`, `Chat.open(config_json = nil) { \|c\| ... }` (free with `close`) | `new Chat(?string $juiceboxConfigJson = null)` (free with `close()`) |
| 2 | **update_config** | `update_config(&self, config)` | `updateConfig(config: string)` | `update_config(config_json: str)` | `UpdateConfig(configJSON string) error` | `updateConfig(String)` | `UpdateConfig(string)` | `update_config(config_json)` | `updateConfig(string $configJson)` |
| 3 | **set_reject_unverified** | `set_reject_unverified(&self, reject: bool)` | `setRejectUnverified(reject: boolean)` | `set_reject_unverified(reject: bool)` | `SetRejectUnverified(reject bool)` | `setRejectUnverified(boolean)` | `SetRejectUnverified(bool)` | `set_reject_unverified(reject)` | `setRejectUnverified(bool $reject)` |
| 3a | **set_feature_switches** | `set_feature_switches(&self, status: u16, body: &[u8])` | — | — | — | — | — | — | — |
| 3b | **feature_switches_url** | `feature_switches_url(&self) → String` | — | — | — | — | — | — | — |

A chat takes its Juicebox config when it's created, in every binding, and
`update_config` sets or replaces it: on first boot, when the account has no
config yet, or to refresh its tokens. A Juicebox call already under way
keeps the config it started with. The C ABI's
`chat_xdk_new(juicebox_config_json, &chat)` takes it the same way, NULL for
none. A chat created without one (`Chat::default()`,
`createChat({ getAuthToken })`, `Chat()`, `New()`, `new Chat()`,
`chat_xdk_new(NULL, &chat)`) runs every crypto call, and until it has one
`setup`, `unlock`, `change_pin` and `delete` fail with an invalid-state
error worded the same in every binding: `Invalid state: no Juicebox config:
pass the juicebox_config the X API returns when you create the chat, or
call update_config() first`. An empty or blank config string is no config:
creating a chat with one, or passing one to `update_config`, fails with that
error in every binding, and so does Rust's
`JuiceboxConfig::from_x_api_json`, which reads the config the X API returns
(a malformed config fails with an invalid-input error naming the problem).

Rust's `set_feature_switches`, and the C ABI's
`chat_xdk_set_feature_switches(chat, status, body, body_len)`, hand a chat
the answer to `GET /2/chat/features`, which the bindings read themselves
(see [ARCHITECTURE.md](ARCHITECTURE.md#feature-switches)). Request the URL
`feature_switches_url` (`chat_xdk_feature_switches_url`) returns once you
have called `set_identity`: `FEATURES_ENDPOINT`
(`CHAT_XDK_FEATURES_ENDPOINT` in `chat_xdk.h`) with the sender's bucket, the
last four digits of the user id, so every chat of one sender gets the same
answer. Where the `CHAT_XDK_API_BASE_URL` environment variable names
another base URL for the X API, the URL is `/2/chat/features` on that one.
Make the request without credentials, within `FEATURES_TIMEOUT_MS`
(`CHAT_XDK_FEATURES_TIMEOUT_MS`), reading at most one byte past
`FEATURES_MAX_BODY` (`CHAT_XDK_FEATURES_MAX_BODY`), pass its status, 0 when
no response arrived, and body, and request it again every
`FEATURES_REFRESH_MS` (`CHAT_XDK_FEATURES_REFRESH_MS`, 5 minutes) so a
change reaches the running chat. Sends default to v1 (per-message keys)
unless an answer explicitly sets `v1_send` to `false` (v0), returning to v1
if a later answer sets it to `true` or omits it. Each answer that is a 200
with a features object no longer than the limit replaces the one before; any
other status or body changes nothing, so retry a request that fails, as the
bindings do: 1 second later, then after twice the previous wait, at most 5
minutes apart.

The config JSON accepted by the constructor and `update_config` supports
three shapes, checked in this order:

1. **Direct SDK config** — `{"sdk_config": "<json string>", "tokens": {realm_id: token}, "max_guess_count": N}`;
   `sdk_config` goes straight to the Juicebox SDK. Default guesses: 20.
2. **X API `juicebox_config` object** — the `juicebox_config` field from
   `GET /2/users/{id}/public_keys` (your own user), passed through as-is:
   `{"key_store_token_map_json": "...", "max_guess_count": N, "token_map": [...]}`.
   The `key_store_token_map_json` string is used **verbatim** as the SDK
   config — it carries each realm's `public_key` and the server's
   register/recover thresholds, which the realms require — and auth tokens
   come from `token_map`. A malformed embedded config is an error. Default
   guesses: 20. **This is the shape to use with the X API.**
3. **Bare `token_map` array** — `{"token_map": [{key, value: {address, token}}, ...]}`
   with no `key_store_token_map_json`; the realm list and majority
   thresholds are derived. This derivation cannot recover realm public
   keys, so it only works against realms that don't require them. Default
   guesses: 5.

The guess budget is the config's `max_guess_count` in every binding. In JS,
realm auth tokens always come from the `getAuthToken` callback instead of
the config, so the SDK reads the config without its `tokens` / `token_map`
token fields, and accepts a raw realms config as a fourth shape.

`createChat`'s `juiceboxConfig` is optional to support **JS first boot**: the
account's `juicebox_config` is created by `POST /2/users/{id}/public_keys`, so
a brand-new user has none yet. Created without a config, the instance runs
every crypto method (including `generateKeypairs`) but builds no Juicebox
client; `setup`/`unlock`/`changePin`/`delete` throw the invalid-state error
above until `updateConfig` supplies a real config. The first-boot flow is:
`createChat({ getAuthToken })` → `generateKeypairs()` → caller POSTs the
payload → `updateConfig(configFromGet)` → `setup(pin)`. Already-provisioned
accounts pass `juiceboxConfig` at creation. `createChat()` without
`getAuthToken` creates a chat without Juicebox, which loads no
juicebox-sdk; on a server, the chat from `@xdevplatform/chat-xdk-server`
loads saved keys with `importKeys` (see [Key Management](#key-management)).

### Juicebox Key Storage

| # | Method | Rust | JS | Python | Go | JVM | .NET | Ruby | PHP |
|---|--------|------|-----|--------|-----|------|------|------|-----|
| 4 | **setup** | `async setup(pin: &[u8]) → PublicKeys` | `setup(pin: string \| Uint8Array) → Promise<PublicKeys>` | `setup(pin: str \| bytes \| bytearray) → PublicKeys`, `async setup_async(pin)` | `Setup(pin []byte) (*PublicKeys, error)` | `setup(byte[] pin)`, `setupAsync(byte[] pin)` → `CompletableFuture<PublicKeys>` | `Setup(byte[] pin)`, `SetupAsync(byte[] pin)` → `Task<PublicKeys>` | `setup(pin)` → `PublicKeys` | `setup(string $pin)` → `PublicKeys` |
| 5 | **unlock** | `async unlock(pin: &[u8])` | `unlock(pin: string \| Uint8Array) → Promise<void>` | `unlock(pin)`, `async unlock_async(pin)` | `Unlock(pin []byte) error` | `unlock(byte[] pin)`, `unlockAsync(byte[] pin)` | `Unlock(byte[] pin)`, `UnlockAsync(byte[] pin)` | `unlock(pin)` | `unlock(string $pin)` |
| 6 | **change_pin** | `async change_pin(old: &[u8], new: &[u8])` | `changePin(old: string \| Uint8Array, new: string \| Uint8Array) → Promise<void>` | `change_pin(old_pin, new_pin)`, `async change_pin_async(old_pin, new_pin)` | `ChangePin(oldPin, newPin []byte) error` | `changePin(byte[] oldPin, byte[] newPin)`, `changePinAsync(…)` | `ChangePin(byte[] oldPin, byte[] newPin)`, `ChangePinAsync(…)` | `change_pin(old_pin, new_pin)` | `changePin(string $oldPin, string $newPin)` |
| 7 | **delete** | `async delete()` | `delete() → Promise<void>` | `delete()`, `async delete_async()` | `Delete() error` | `delete()`, `deleteAsync()` | `Delete()`, `DeleteAsync()` | `delete` | `delete()` |
| 8 | **lock** | `lock()` | `lock()` | `lock()` | `Lock()` | `lock()` | `Lock()` | `lock` | `lock()` |
| 9 | **is_unlocked** | `is_unlocked() → bool` | `isUnlocked() → boolean` | `is_unlocked() → bool` | `IsUnlocked() bool` | `isUnlocked()` | `IsUnlocked { get; }` | `unlocked?` | `isUnlocked()` → `bool` |
| 10 | **has_identity_key** | `has_identity_key() → bool` | `hasIdentityKey() → boolean` | `has_identity_key() → bool` | `HasIdentityKey() bool` | `hasIdentityKey()` | `HasIdentityKey { get; }` | `has_identity_key?` | `hasIdentityKey()` → `bool` |

### Key Management

| # | Method | Rust | JS | Python | Go | JVM | .NET | Ruby | PHP |
|---|--------|------|-----|--------|-----|------|------|------|-----|
| 11 | **generate_keypairs** | `→ PublicKeyRegistrationPayload` | `generateKeypairs() → object` | `generate_keypairs() → PublicKeyRegistrationPayload` | `GenerateKeypairs() (*PublicKeyRegistrationPayload, error)` | `generateKeypairs()` | `GenerateKeypairs()` | `generate_keypairs` → `PublicKeyRegistrationPayload` | `generateKeypairs()` → `PublicKeyRegistrationPayload` |
| 12 | **get_public_keys** | `→ PublicKeys` | `getPublicKeys() → object` | `get_public_keys() → PublicKeys` | `GetPublicKeys() (*PublicKeys, error)` | `getPublicKeys()` | `GetPublicKeys()` | `get_public_keys` → `PublicKeys` | `getPublicKeys()` → `PublicKeys` |
| 13 | **get_public_key_fingerprint** | `→ String` | `getPublicKeyFingerprint() → string` | `get_public_key_fingerprint() → str` | `GetPublicKeyFingerprint() (string, error)` | `getPublicKeyFingerprint()` | `GetPublicKeyFingerprint()` | `get_public_key_fingerprint` → `String` | `getPublicKeyFingerprint()` → `string` |
| 14 | **export_keys** | `→ Vec<u8>` | `exportKeys() → Uint8Array` (`@xdevplatform/chat-xdk-server` only) | `export_keys() → bytearray` | `ExportKeys() ([]byte, error)` | `exportKeys()` → `byte[]` | `ExportKeys()` → `byte[]` | `export_keys` → binary `String` | `exportKeys()` → binary `string` |
| 15 | **import_keys** | `import_keys(&ImportKeysParams)` | `importKeys(params: ImportKeysParams)` (`@xdevplatform/chat-xdk-server` only) | `import_keys(ImportKeysParams)` | `ImportKeys(ImportKeysParams) error` | `importKeys(ImportKeysParams)` | `ImportKeys(ImportKeysParams)` | `import_keys(ImportKeysParams)` | `importKeys(ImportKeysParams)` |
| 16 | **set_identity** | `set_identity(&SetIdentityParams) → Result<()>` | `setIdentity(params: SetIdentityParams)` | `set_identity(SetIdentityParams)` | `SetIdentity(SetIdentityParams) error` | `setIdentity(SetIdentityParams)` | `SetIdentity(SetIdentityParams)` | `set_identity(SetIdentityParams)` | `setIdentity(SetIdentityParams)` |

`export_keys` returns **unencrypted** private key material — handle with
care, and zero the bytes once stored (Python returns a mutable `bytearray`
so callers can zero it). It requires a loaded identity key (the signing key
is optional, giving a 32-byte export) and fails with an invalid-state error
when none is loaded, in every binding.

JS ships two npm packages over one WebAssembly engine. The chat
`@xdevplatform/chat-xdk` creates, the one browsers load, has no
`importKeys` or `exportKeys`: it keeps its keys in Juicebox (`setup`,
`unlock`), and no method returns them, so no script in a page can ask it
for them. `@xdevplatform/chat-xdk-server`, for Node servers that keep keys
in their own secret store, exports the same API, and its `createChat`
returns a `ServerChat`, a `ChatWithJuicebox` with `importKeys` and
`exportKeys`. It resolves only under the `node` export condition, so a
bundler building for browsers can't include it.

Both calls take a params object, as every call with more than one input
does. `ImportKeysParams` holds the key blob (`keys`) and an optional
`signing_key_version`; `SetIdentityParams` holds `user_id` and
`signing_key_version`.

The SDK needs to know the version the X API reports for your registered
public key, so KeyChange participant entries targeting other key versions are
skipped. Set it in either of two equivalent ways: pass `signing_key_version`
in `ImportKeysParams`, or call `set_identity`, which sets it together with the
user id. After registering the keys from `generate_keypairs`, call
`set_identity` with the `public_key_version` the registration returns.

`set_identity` stores the **session identity**.
Every method with optional `sender_id` / `signing_key_version` fields — the
`encrypt_*` family and every `prepare_*` method — resolves omitted values
from it. Passing optional `client_app_id` (`clientAppId` in JS/Java/PHP,
`ClientAppID` in Go, `ClientAppId` in .NET, `client_app_id` in Rust/Python/Ruby)
turns on **connected-app mode** for the entire `Chat` session: on non-self 1:1
key changes, sends, read receipts, message deletes, conversation
archive/unarchive, conversation delete, message TTL, screen capture,
mute/unmute, and `recover_send` recovery, the SDK infers which participant
authorized that app and signs on their behalf. Connected-app mode also supports
group (`g…`) sends, conversation actions, group actions (`prepare_group_*`),
and group key changes (`prepare_group_create`, `prepare_group_members_change`,
`prepare_group_members_remove`, `prepare_conversation_key_change`, and
`recover_send` with `recipient_key_changed`); group sends and actions require
an explicit `sender_id`, while group key changes infer `sender_id` when
unambiguous or accept it explicitly. Self-DMs and bare user IDs without
`sender_id` remain rejected in connected-app mode. Because connected-app mode
applies to the whole session, an app owner that also sends its own direct DMs
or self-DMs should use a separate `Chat` instance without `client_app_id`
(see [Connected apps](#connected-apps)). On both paths, sending or preparing a
1:1 action checks that the resolved event sender is one of the two participants
in the conversation ID. Calling a signing method with neither a
per-call value nor a session identity is an error. After `set_identity`, the
bindings read the feature switches again for the sender's bucket, the last four
digits of the user id (see [ARCHITECTURE.md](ARCHITECTURE.md#feature-switches)).

`decrypt_events`
reports the version to encrypt with per conversation, in `latest_versions`:
the newest key change of each of the batch's conversations whose signature
verified, held monotonic for the lifetime of the instance, so neither a
replayed older key change nor one the SDK could not verify sets what you
encrypt with. Only key changes signed at version ≥ 6 (whose signed payload
embeds the plaintext key) can verify; until one does, a conversation has no
entry. `latest_version` is that version when every event of the batch belongs
to one conversation, and null when it has none. It is also null for a batch
whose events belong to more than one conversation, where one version cannot
name each conversation's key: read `latest_versions[conversation_id]`. The
keys follow the same pattern: `keys_by_conversation` holds each conversation's
keys, and `keys` the batch's keys by version alone. A key change that did not
verify never sets the version to encrypt with, and is reported in
`unverified_key_changes` (see
[decrypt_events](#decrypt_events--batch-self-contained)).

PINs passed to `setup`/`change_pin` must be at least 4 characters and must
not be a single repeated character or a sequential digit run; `unlock`
performs no validation so existing registrations stay recoverable. The SDK
core applies the rule in every binding. The Rust core takes PINs as
`&[u8]`, Go, .NET, the JVM and the C ABI take bytes, Python takes `str`,
`bytes` or `bytearray`, Ruby and PHP take strings (binary bytes), and JS a
string or a `Uint8Array`, so callers can zeroize their buffers.

A wrong PIN fails `unlock` (and `change_pin`, which unlocks with the old PIN
first) with an error of the invalid-PIN kind that carries the attempt budget
Juicebox reports after the failure. `0` means the budget is exhausted and
the stored keys are locked; it is absent when no count is available: Rust
`SdkError::guesses_remaining() → Option<u16>`, Python
`InvalidPinError.guesses_remaining` (`int | None`), JS
`ChatXdkError.guessesRemaining` (`number | null`), Go
`(*chatxdk.Error).GuessesRemaining` (`*int`), .NET
`ChatXdkException.GuessesRemaining` (`int?`), JVM
`ChatXdkException.getGuessesRemaining()` (`Integer`), Ruby
`ChatXdk::InvalidPinError#guesses_remaining` (`Integer | nil`), PHP
`ChatXdkException::$guessesRemaining` / `getGuessesRemaining()` (`?int`), and
the C ABI error document's `guesses_remaining`. The message reads
`Juicebox error: Invalid PIN: guesses_remaining=N` in every binding.

### Conversation Keys

| # | Method | Rust | JS | Python | Go | JVM | .NET | Ruby | PHP |
|---|--------|------|-----|--------|-----|------|------|------|-----|
| 17 | **decrypt_conversation_key** | `(encrypted_b64: &str) → XChatConversationKey` | `decryptConversationKey(b64: string) → Uint8Array` | `decrypt_conversation_key(b64: str) → bytes` | `DecryptConversationKey(encryptedKeyB64 string) ([]byte, error)` | `decryptConversationKey(String)` → `byte[]` | `DecryptConversationKey(string)` → `byte[]` | `decrypt_conversation_key(b64)` → binary `String` | `decryptConversationKey(string $b64)` → binary `string` |
| 18 | **prepare_conversation_key_change** | `prepare_conversation_key_change(&ConversationKeyChangeParams) → PreparedConversationChange` | `prepareConversationKeyChange(params)` / `prepareConversationKeyChangeAsync(params)` → `PreparedConversationChange` | `prepare_conversation_key_change(ConversationKeyChangeParams) → dict` | `PrepareConversationKeyChange(ConversationKeyChangeParams) (*PreparedConversationChange, error)` | `prepareConversationKeyChange(ConversationKeyChangeParams)` | `PrepareConversationKeyChange(ConversationKeyChangeParams)` / `PrepareConversationKeyChangeAsync(…)` | `prepare_conversation_key_change(ConversationKeyChangeParams)` → `PreparedConversationChange` | `prepareConversationKeyChange(ConversationKeyChangeParams)` → `PreparedConversationChange` |
| 19 | **prepare_group_members_change** | `prepare_group_members_change(&GroupMembersChangeParams) → PreparedConversationChange` | `prepareGroupMembersChange(params)` / `prepareGroupMembersChangeAsync(params)` → `PreparedConversationChange` | `prepare_group_members_change(GroupMembersChangeParams) → dict` | `PrepareGroupMembersChange(GroupMembersChangeParams) (*PreparedConversationChange, error)` | `prepareGroupMembersChange(GroupMembersChangeParams)` | `PrepareGroupMembersChange(GroupMembersChangeParams)` / `PrepareGroupMembersChangeAsync(…)` | `prepare_group_members_change(GroupMembersChangeParams)` → `PreparedConversationChange` | `prepareGroupMembersChange(GroupMembersChangeParams)` → `PreparedConversationChange` |
| 20 | **prepare_group_create** | `prepare_group_create(&GroupCreateParams) → PreparedConversationChange` | `prepareGroupCreate(params)` / `prepareGroupCreateAsync(params)` → `PreparedConversationChange` | `prepare_group_create(GroupCreateParams) → dict` | `PrepareGroupCreate(GroupCreateParams) (*PreparedConversationChange, error)` | `prepareGroupCreate(GroupCreateParams)` | `PrepareGroupCreate(GroupCreateParams)` / `PrepareGroupCreateAsync(…)` | `prepare_group_create(GroupCreateParams)` → `PreparedConversationChange` | `prepareGroupCreate(GroupCreateParams)` → `PreparedConversationChange` |
| 49 | **prepare_group_members_remove** | `prepare_group_members_remove(&GroupMembersRemoveParams) → PreparedConversationChange` | `prepareGroupMembersRemove(params)` / `prepareGroupMembersRemoveAsync(params)` → `PreparedConversationChange` | `prepare_group_members_remove(GroupMembersRemoveParams) → dict` | `PrepareGroupMembersRemove(GroupMembersRemoveParams) (*PreparedConversationChange, error)` | `prepareGroupMembersRemove(GroupMembersRemoveParams)` | `PrepareGroupMembersRemove(GroupMembersRemoveParams)` / `PrepareGroupMembersRemoveAsync(…)` | `prepare_group_members_remove(GroupMembersRemoveParams)` → `PreparedConversationChange` | `prepareGroupMembersRemove(GroupMembersRemoveParams)` → `PreparedConversationChange` |
| 50 | **prepare_group_leave** | `prepare_group_leave(&GroupLeaveParams) → PreparedAction` | `prepareGroupLeave(params)` / `prepareGroupLeaveAsync(params)` → `PreparedAction` | `prepare_group_leave(GroupLeaveParams) → dict` | `PrepareGroupLeave(GroupLeaveParams) (*PreparedAction, error)` | `prepareGroupLeave(GroupLeaveParams)` → `PreparedAction` | `PrepareGroupLeave(GroupLeaveParams)` / `PrepareGroupLeaveAsync(…)` → `PreparedAction` | `prepare_group_leave(GroupLeaveParams)` → `PreparedAction` | `prepareGroupLeave(GroupLeaveParams)` → `PreparedAction` |
| 51 | **prepare_group_title_change** | `prepare_group_title_change(&GroupTitleChangeParams) → PreparedGroupMetadataChange` | `prepareGroupTitleChange(params)` / `prepareGroupTitleChangeAsync(params)` → `PreparedGroupMetadataChange` | `prepare_group_title_change(GroupTitleChangeParams) → dict` | `PrepareGroupTitleChange(GroupTitleChangeParams) (*PreparedGroupMetadataChange, error)` | `prepareGroupTitleChange(GroupTitleChangeParams)` → `PreparedGroupMetadataChange` | `PrepareGroupTitleChange(GroupTitleChangeParams)` / `PrepareGroupTitleChangeAsync(…)` → `PreparedGroupMetadataChange` | `prepare_group_title_change(GroupTitleChangeParams)` → `PreparedGroupMetadataChange` | `prepareGroupTitleChange(GroupTitleChangeParams)` → `PreparedGroupMetadataChange` |
| 52 | **prepare_group_avatar_change** | `prepare_group_avatar_change(&GroupAvatarChangeParams) → PreparedAction` | `prepareGroupAvatarChange(params)` / `prepareGroupAvatarChangeAsync(params)` → `PreparedAction` | `prepare_group_avatar_change(GroupAvatarChangeParams) → dict` | `PrepareGroupAvatarChange(GroupAvatarChangeParams) (*PreparedAction, error)` | `prepareGroupAvatarChange(GroupAvatarChangeParams)` → `PreparedAction` | `PrepareGroupAvatarChange(GroupAvatarChangeParams)` / `PrepareGroupAvatarChangeAsync(…)` → `PreparedAction` | `prepare_group_avatar_change(GroupAvatarChangeParams)` → `PreparedAction` | `prepareGroupAvatarChange(GroupAvatarChangeParams)` → `PreparedAction` |
| 53 | **prepare_group_description_change** | `prepare_group_description_change(&GroupDescriptionChangeParams) → PreparedGroupMetadataChange` | `prepareGroupDescriptionChange(params)` / `prepareGroupDescriptionChangeAsync(params)` → `PreparedGroupMetadataChange` | `prepare_group_description_change(GroupDescriptionChangeParams) → dict` | `PrepareGroupDescriptionChange(GroupDescriptionChangeParams) (*PreparedGroupMetadataChange, error)` | `prepareGroupDescriptionChange(GroupDescriptionChangeParams)` → `PreparedGroupMetadataChange` | `PrepareGroupDescriptionChange(GroupDescriptionChangeParams)` / `PrepareGroupDescriptionChangeAsync(…)` → `PreparedGroupMetadataChange` | `prepare_group_description_change(GroupDescriptionChangeParams)` → `PreparedGroupMetadataChange` | `prepareGroupDescriptionChange(GroupDescriptionChangeParams)` → `PreparedGroupMetadataChange` |
| 54 | **prepare_group_admins_add** | `prepare_group_admins_add(&GroupAdminsAddParams) → PreparedAction` | `prepareGroupAdminsAdd(params)` / `prepareGroupAdminsAddAsync(params)` → `PreparedAction` | `prepare_group_admins_add(GroupAdminsAddParams) → dict` | `PrepareGroupAdminsAdd(GroupAdminsAddParams) (*PreparedAction, error)` | `prepareGroupAdminsAdd(GroupAdminsAddParams)` → `PreparedAction` | `PrepareGroupAdminsAdd(GroupAdminsAddParams)` / `PrepareGroupAdminsAddAsync(…)` → `PreparedAction` | `prepare_group_admins_add(GroupAdminsAddParams)` → `PreparedAction` | `prepareGroupAdminsAdd(GroupAdminsAddParams)` → `PreparedAction` |
| 55 | **prepare_group_admins_remove** | `prepare_group_admins_remove(&GroupAdminsRemoveParams) → PreparedAction` | `prepareGroupAdminsRemove(params)` / `prepareGroupAdminsRemoveAsync(params)` → `PreparedAction` | `prepare_group_admins_remove(GroupAdminsRemoveParams) → dict` | `PrepareGroupAdminsRemove(GroupAdminsRemoveParams) (*PreparedAction, error)` | `prepareGroupAdminsRemove(GroupAdminsRemoveParams)` → `PreparedAction` | `PrepareGroupAdminsRemove(GroupAdminsRemoveParams)` / `PrepareGroupAdminsRemoveAsync(…)` → `PreparedAction` | `prepare_group_admins_remove(GroupAdminsRemoveParams)` → `PreparedAction` | `prepareGroupAdminsRemove(GroupAdminsRemoveParams)` → `PreparedAction` |
| 56 | **prepare_group_invite_enable** | `prepare_group_invite_enable(&GroupInviteEnableParams) → PreparedAction` | `prepareGroupInviteEnable(params)` / `prepareGroupInviteEnableAsync(params)` → `PreparedAction` | `prepare_group_invite_enable(GroupInviteEnableParams) → dict` | `PrepareGroupInviteEnable(GroupInviteEnableParams) (*PreparedAction, error)` | `prepareGroupInviteEnable(GroupInviteEnableParams)` → `PreparedAction` | `PrepareGroupInviteEnable(GroupInviteEnableParams)` / `PrepareGroupInviteEnableAsync(…)` → `PreparedAction` | `prepare_group_invite_enable(GroupInviteEnableParams)` → `PreparedAction` | `prepareGroupInviteEnable(GroupInviteEnableParams)` → `PreparedAction` |
| 57 | **prepare_group_invite_disable** | `prepare_group_invite_disable(&GroupInviteDisableParams) → PreparedAction` | `prepareGroupInviteDisable(params)` / `prepareGroupInviteDisableAsync(params)` → `PreparedAction` | `prepare_group_invite_disable(GroupInviteDisableParams) → dict` | `PrepareGroupInviteDisable(GroupInviteDisableParams) (*PreparedAction, error)` | `prepareGroupInviteDisable(GroupInviteDisableParams)` → `PreparedAction` | `PrepareGroupInviteDisable(GroupInviteDisableParams)` / `PrepareGroupInviteDisableAsync(…)` → `PreparedAction` | `prepare_group_invite_disable(GroupInviteDisableParams)` → `PreparedAction` | `prepareGroupInviteDisable(GroupInviteDisableParams)` → `PreparedAction` |
| 58 | **prepare_group_join_request** | `prepare_group_join_request(&GroupJoinRequestParams) → PreparedAction` | `prepareGroupJoinRequest(params)` / `prepareGroupJoinRequestAsync(params)` → `PreparedAction` | `prepare_group_join_request(GroupJoinRequestParams) → dict` | `PrepareGroupJoinRequest(GroupJoinRequestParams) (*PreparedAction, error)` | `prepareGroupJoinRequest(GroupJoinRequestParams)` → `PreparedAction` | `PrepareGroupJoinRequest(GroupJoinRequestParams)` / `PrepareGroupJoinRequestAsync(…)` → `PreparedAction` | `prepare_group_join_request(GroupJoinRequestParams)` → `PreparedAction` | `prepareGroupJoinRequest(GroupJoinRequestParams)` → `PreparedAction` |
| 59 | **prepare_group_join_reject** | `prepare_group_join_reject(&GroupJoinRejectParams) → PreparedAction` | `prepareGroupJoinReject(params)` / `prepareGroupJoinRejectAsync(params)` → `PreparedAction` | `prepare_group_join_reject(GroupJoinRejectParams) → dict` | `PrepareGroupJoinReject(GroupJoinRejectParams) (*PreparedAction, error)` | `prepareGroupJoinReject(GroupJoinRejectParams)` → `PreparedAction` | `PrepareGroupJoinReject(GroupJoinRejectParams)` / `PrepareGroupJoinRejectAsync(…)` → `PreparedAction` | `prepare_group_join_reject(GroupJoinRejectParams)` → `PreparedAction` | `prepareGroupJoinReject(GroupJoinRejectParams)` → `PreparedAction` |
| 60 | **prepare_message_ttl_change** | `prepare_message_ttl_change(&MessageTtlChangeParams) → PreparedAction` | `prepareMessageTtlChange(params)` / `prepareMessageTtlChangeAsync(params)` → `PreparedAction` | `prepare_message_ttl_change(MessageTtlChangeParams) → dict` | `PrepareMessageTtlChange(MessageTtlChangeParams) (*PreparedAction, error)` | `prepareMessageTtlChange(MessageTtlChangeParams)` → `PreparedAction` | `PrepareMessageTtlChange(MessageTtlChangeParams)` / `PrepareMessageTtlChangeAsync(…)` → `PreparedAction` | `prepare_message_ttl_change(MessageTtlChangeParams)` → `PreparedAction` | `prepareMessageTtlChange(MessageTtlChangeParams)` → `PreparedAction` |
| 61 | **prepare_message_ttl_remove** | `prepare_message_ttl_remove(&MessageTtlRemoveParams) → PreparedAction` | `prepareMessageTtlRemove(params)` / `prepareMessageTtlRemoveAsync(params)` → `PreparedAction` | `prepare_message_ttl_remove(MessageTtlRemoveParams) → dict` | `PrepareMessageTtlRemove(MessageTtlRemoveParams) (*PreparedAction, error)` | `prepareMessageTtlRemove(MessageTtlRemoveParams)` → `PreparedAction` | `PrepareMessageTtlRemove(MessageTtlRemoveParams)` / `PrepareMessageTtlRemoveAsync(…)` → `PreparedAction` | `prepare_message_ttl_remove(MessageTtlRemoveParams)` → `PreparedAction` | `prepareMessageTtlRemove(MessageTtlRemoveParams)` → `PreparedAction` |
| 66 | **prepare_conversation_mute** | `prepare_conversation_mute(&ConversationMuteParams) → PreparedAction` | `prepareConversationMute(params)` / `prepareConversationMuteAsync(params)` → `PreparedAction` | `prepare_conversation_mute(ConversationMuteParams) → dict` | `PrepareConversationMute(ConversationMuteParams) (*PreparedAction, error)` | `prepareConversationMute(ConversationMuteParams)` → `PreparedAction` | `PrepareConversationMute(ConversationMuteParams)` / `PrepareConversationMuteAsync(…)` → `PreparedAction` | `prepare_conversation_mute(ConversationMuteParams)` → `PreparedAction` | `prepareConversationMute(ConversationMuteParams)` → `PreparedAction` |
| 62 | **prepare_screen_capture** | `prepare_screen_capture(&ScreenCaptureParams) → PreparedAction` | `prepareScreenCapture(params)` / `prepareScreenCaptureAsync(params)` → `PreparedAction` | `prepare_screen_capture(ScreenCaptureParams) → dict` | `PrepareScreenCapture(ScreenCaptureParams) (*PreparedAction, error)` | `prepareScreenCapture(ScreenCaptureParams)` → `PreparedAction` | `PrepareScreenCapture(ScreenCaptureParams)` / `PrepareScreenCaptureAsync(…)` → `PreparedAction` | `prepare_screen_capture(ScreenCaptureParams)` → `PreparedAction` | `prepareScreenCapture(ScreenCaptureParams)` → `PreparedAction` |
| 65 | **prepare_conversation_archive** | `prepare_conversation_archive(&ConversationArchiveParams) → PreparedAction` | `prepareConversationArchive(params)` / `prepareConversationArchiveAsync(params)` → `PreparedAction` | `prepare_conversation_archive(ConversationArchiveParams) → dict` | `PrepareConversationArchive(ConversationArchiveParams) (*PreparedAction, error)` | `prepareConversationArchive(ConversationArchiveParams)` → `PreparedAction` | `PrepareConversationArchive(ConversationArchiveParams)` / `PrepareConversationArchiveAsync(…)` → `PreparedAction` | `prepare_conversation_archive(ConversationArchiveParams)` → `PreparedAction` | `prepareConversationArchive(ConversationArchiveParams)` → `PreparedAction` |
| 67 | **prepare_conversation_delete** | `prepare_conversation_delete(&ConversationDeleteParams) → PreparedAction` | `prepareConversationDelete(params)` / `prepareConversationDeleteAsync(params)` → `PreparedAction` | `prepare_conversation_delete(ConversationDeleteParams) → dict` | `PrepareConversationDelete(ConversationDeleteParams) (*PreparedAction, error)` | `prepareConversationDelete(ConversationDeleteParams)` → `PreparedAction` | `PrepareConversationDelete(ConversationDeleteParams)` / `PrepareConversationDeleteAsync(…)` → `PreparedAction` | `prepare_conversation_delete(ConversationDeleteParams)` → `PreparedAction` | `prepareConversationDelete(ConversationDeleteParams)` → `PreparedAction` |

Each `prepare_*`, `encrypt_*`, `decrypt_event(s)` and file method takes a
single params value, named the same in every language: Rust
`chat_xdk_core::*Params`, JS plain objects matching the exported interfaces,
and the `*Params` classes/structs in Python, Go, JVM, .NET, Ruby, and PHP. The Python classes take the required fields positionally and
the optional ones as keywords, and expose every field as a read/write
attribute. Field names follow each language's idiom: `snake_case` in
Rust/Python/Ruby (`sender_id`), `camelCase` in JS/JVM/PHP (`senderId`), `PascalCase` in
Go/.NET (`SenderID` / `SenderId`).

On every prepare method, `sender_id` / `signing_key_version` are optional
overrides: omitted values (unset / `None` / `null` / empty string) resolve
from the session identity set via `set_identity`.

Methods 18, 19, 20 and 49 make a conversation key and encrypt it to their
members. Each takes `public_keys` as optional: with none, it encrypts to the
public keys the chat has stored for the members its params name. While the
key cache is on, each caches the key it makes as the conversation's newest.
JS and .NET also have an `Async` form of each (`prepareGroupCreateAsync`,
`PrepareGroupCreateAsync`, and so on), which first fetches the public keys
the chat lacks through the public-keys hook; in the other languages the
methods themselves call the hook. See [Public keys and the
hook](#public-keys-and-the-hook).

### Events

| # | Method | Rust | JS | Python | Go | JVM | .NET | Ruby | PHP |
|---|--------|------|-----|--------|-----|------|------|------|-----|
| 21 | **extract_conversation_keys** | `(events: &[&str]) → ConversationKeyResult` | `extractConversationKeys(string[]) → ConversationKeyResult` | `extract_conversation_keys(list[str]) → dict` | `ExtractConversationKeys(events []string) (*ConversationKeyBundle, error)` | `extractConversationKeys(List<String>)` | `ExtractConversationKeys(IEnumerable<string>)` | `extract_conversation_keys(events)` → `ConversationKeyResult` | `extractConversationKeys(array $events)` → `ConversationKeyResult` |
| 22 | **set_cache_keys** | `set_cache_keys(enabled: bool)` | `setCacheKeys(enabled: boolean)` | `set_cache_keys(enabled: bool)` | `SetCacheKeys(enabled bool)` | `setCacheKeys(boolean)` | `SetCacheKeys(bool)` | `set_cache_keys(enabled)` | `setCacheKeys(bool $enabled)` |
| 23 | **set_signing_keys** | `set_signing_keys(&[SigningKeyEntry])` | `setSigningKeys(signingKeys: SigningKeyEntry[])` | `set_signing_keys(list[dict])` | `SetSigningKeys(keys []SigningKeyEntry) error` | `setSigningKeys(List<SigningKeyEntry>)` | `SetSigningKeys(IReadOnlyList<SigningKeyEntry>)` | `set_signing_keys(keys)` | `setSigningKeys(array $keys)` |
| 23a | **add_signing_keys** | `add_signing_keys(&[SigningKeyEntry])` | `addSigningKeys(signingKeys: SigningKeyEntry[])` | `add_signing_keys(list[dict])` | `AddSigningKeys(keys []SigningKeyEntry) error` | `addSigningKeys(List<SigningKeyEntry>)` | `AddSigningKeys(IReadOnlyList<SigningKeyEntry>)` | `add_signing_keys(keys)` | `addSigningKeys(array $keys)` |
| 23b | **add_public_keys** | `add_public_keys(&HashMap<String, Vec<PublicKeyRecord>>)` | `addPublicKeys(records: PublicKeyRecords)` | `add_public_keys(dict[str, list[dict]])` | `AddPublicKeys(records map[string][]PublicKeyRecord) error` | `addPublicKeys(Map<String, List<PublicKeyRecord>>)` | `AddPublicKeys(IReadOnlyDictionary<string, IReadOnlyList<PublicKeyRecord>>)` | `add_public_keys(records)` | `addPublicKeys(?array $records)` |
| 23c | **missing_public_keys** | `missing_public_keys(&DecryptEventsResult) → Vec<String>` | `missingPublicKeys(result) → string[]` | `missing_public_keys(result) → list[str]` | `MissingPublicKeys(*DecryptEventsResult) ([]string, error)` | `missingPublicKeys(DecryptEventsResult)` → `List<String>` | `MissingPublicKeys(DecryptEventsResult)` → `IReadOnlyList<string>` | `missing_public_keys(result)` → `Array<String>` | `missingPublicKeys(DecryptEventsResult)` → `list<string>` |
| 23d | **set_resolve_public_keys** | `set_resolve_public_keys(Option<ResolvePublicKeys>)` | `createChat({ resolvePublicKeys })`, `setResolvePublicKeys(hook)` | `set_resolve_public_keys(hook)` | `SetResolvePublicKeys(hook)` | `setResolvePublicKeys(PublicKeyResolver)` | `ResolvePublicKeys` property | `set_resolve_public_keys(resolver = nil, &block)` | `setResolvePublicKeys(?callable $resolver)` |
| 23e | **add_conversation_keys** | `add_conversation_keys(&[ConversationKeyRecord]) → Result<()>` | `addConversationKeys(records: ConversationKeyRecord[])` | `add_conversation_keys(records) → None` | `AddConversationKeys([]ConversationKeyRecord) error` | `addConversationKeys(List<ConversationKeyRecord>)` | `AddConversationKeys(IReadOnlyList<ConversationKeyRecord>?)` | `add_conversation_keys(records)` | `addConversationKeys(array\|ConversationKeyRecord\|null $records)` |
| 23f | **set_resolve_conversation_keys** | `set_resolve_conversation_keys(Option<ResolveConversationKeys>)` | `createChat({ resolveConversationKeys })`, `setResolveConversationKeys(hook)` | `set_resolve_conversation_keys(hook)` | `SetResolveConversationKeys(hook)` | `setResolveConversationKeys(ConversationKeyResolver)` | `ResolveConversationKeys` property | `set_resolve_conversation_keys(resolver = nil, &block)` | `setResolveConversationKeys(?callable $resolver)` |
| 23g | **recover_send** | `recover_send(&RecoverSendParams) → SendRecovery` (+ `recover_send_with_version`) | `recoverSend(params)` / `recoverSendAsync(params)` | `recover_send(RecoverSendParams) → SendRecovery` | `RecoverSend(RecoverSendParams) (*SendRecovery, error)` | `recoverSend(RecoverSendParams) → SendRecovery` | `RecoverSend(RecoverSendParams)` / `RecoverSendAsync(RecoverSendParams)` | `recover_send(RecoverSendParams) → SendRecovery` | `recoverSend(RecoverSendParams)` → `SendRecovery` |
| 24 | **decrypt_events** | `decrypt_events(DecryptEventsParams) → DecryptEventsResult` | `decryptEvents(params: DecryptEventsParams) → DecryptEventsResult` | `decrypt_events(DecryptEventsParams) → DecryptEventsResult` | `DecryptEvents(DecryptEventsParams) (*DecryptEventsResult, error)` | `decryptEvents(DecryptEventsParams)` → `DecryptEventsResult` | `DecryptEvents(DecryptEventsParams)` → `DecryptEventsResult` | `decrypt_events(DecryptEventsParams)` → `DecryptEventsResult` | `decryptEvents(DecryptEventsParams)` → `DecryptEventsResult` |
| 24a | **decrypt_events**, fetching missing public keys and conversation keys through the hooks | `decrypt_events` | `decryptEventsAsync(params) → Promise<DecryptEventsResult>` | `decrypt_events` | `DecryptEvents` | `decryptEvents` | `DecryptEventsAsync(DecryptEventsParams)` → `Task<DecryptEventsResult>` | `decrypt_events` | `decryptEvents(DecryptEventsParams)` |
| 25 | **decrypt_event** | `decrypt_event(DecryptEventParams) → Event` | `decryptEvent(params: DecryptEventParams) → Event` | `decrypt_event(DecryptEventParams) → dict` | `DecryptEvent(DecryptEventParams) (*Event, error)` | `decryptEvent(DecryptEventParams)` → `JsonNode` | `DecryptEvent(DecryptEventParams)` → `JsonElement` | `decrypt_event(DecryptEventParams)` → `Hash` | `decryptEvent(DecryptEventParams)` → `array` |

**Session stores for the decrypt/encrypt paths.** Both decrypt methods accept
unset or empty key fields and fall back to the chat's opt-in session stores:

- `set_signing_keys(entries)` stores signing keys that `decrypt_events` and
  `decrypt_event` use when their params' `signing_keys` is unset or empty.
  Each call replaces the previous set. `add_signing_keys(entries)` adds to
  the set instead: an entry replaces the stored entry of the same user and
  key version, and any other is added, so keys fetched for one more user
  don't have to be passed with every key fetched before. Only these two
  calls and `add_public_keys` populate the store — a key carried inside an
  event is never trusted for verification. With a public-keys hook set, add
  keys rather than replace them: `set_signing_keys` also drops the keys the
  hook fetched.
- `set_cache_keys(enabled)` enables the conversation-key cache (**off by
  default**). While enabled, the cache keeps, per conversation, every key it
  is given, by key version:

  - the key of each key change whose signature verified, from
    `decrypt_events` and from `decrypt_event` (send-eligible);
  - the key of each v6+ key change verified by `add_conversation_keys` or
    `recover_send` (send-eligible), and historical pre-v6 key changes
    accepted by `add_conversation_keys` as decrypt-only (subject to the
    conversation's verified v6+ signature-version floor);
  - the key each prepare call makes: `prepare_conversation_key_change`,
    `prepare_group_create`, `prepare_group_members_change` and
    `prepare_group_members_remove` (send-eligible).

  A call that omits its conversation key reads it from the cache. The
  `encrypt_*` methods, the group title and description prepares and
  `prepare_group_avatar_change` use the conversation's newest send-eligible
  key (never a decrypt-only pre-v6 key). `decrypt_event`, `decrypt_file` and
  `file_decryptor` use the key at the version the event names, so a message
  under an older or historical pre-v6 key still decrypts. Disabling clears
  the cache; the cached keys zeroize on drop.

  `extract_conversation_keys` never feeds the cache: that method adopts
  every decryptable key without signature checks, and the cache holds
  verified keys and the chat's own. To use its result, pass the returned key
  map (`keys`, or the event's conversation's entry in
  `keys_by_conversation`) to `decrypt_event` explicitly.

  A prepared key is cached when the prepare call returns, before its
  request is sent. If the X API rejects the request, no one else holds that
  key, and the cache still has it as the conversation's newest: prepare the
  change again, or pass the key to encrypt with explicitly, until a newer
  key change verifies.

- `add_public_keys(records)` adds other users' public keys to the stored
  signing keys, in the shape the X API returns them, and
  `set_resolve_public_keys(hook)` sets a hook that fetches them when a call
  lacks them. See [Public keys and the hook](#public-keys-and-the-hook).
- `add_conversation_keys(records)` verifies and caches `ConversationKeyRecord`s
  from `GET /2/chat/conversations/:id/keys`, and
  `set_resolve_conversation_keys(hook)` sets a hook that fetches them on a
  cold cache or during `decrypt_events` / `recover_send`. See
  [Conversation keys and send recovery](#conversation-keys-get-2chatconversationsidkeys-and-send-recovery).

An explicit non-empty value always wins over the stores. The stores do not
change the two decrypt contracts: `decrypt_events` collects per-event errors
in the result and throws only for invalid params, and `decrypt_event` throws
on failure.

---

#### When to use which

| Scenario | Use |
|---|---|
| Initial load — fetching all events for a conversation | `decryptEvents` |
| Polling / paginating through conversation history | `decryptEvents` |
| Single webhook event arrives and you already have conversation keys cached | `decryptEvent` |
| Real-time stream where events arrive one at a time | `decryptEvent` with cached keys |

**Typical flow:**
1. Once per instance: set a `resolvePublicKeys` hook, which fetches the public keys a call lacks and turns the key cache on (see [Public keys and the hook](#public-keys-and-the-hook)). Without a hook: `setSigningKeys(allParticipantKeys)` and `setCacheKeys(true)`, where "all participants" includes every member who made a key change, whether or not they wrote a message you are decrypting (see [Signing keys for key changes](#signing-keys-for-key-changes))
2. Use `decryptEvents({ events })` on first load (`decryptEventsAsync` in JS and .NET, to have the hook called) — it extracts conversation keys and returns them (and, with caching on, retains the key of every key change that verified). Check `missingSigningKeys`, `unverifiedKeyChanges`, `undecryptableKeyChanges` and `rejectedSigningKeys` on the result: an entry means an event's sender's signing key was not there, a key change did not verify, a key change's key could not be decrypted, or a signing key was left out
3. When new events arrive individually (webhooks, polling), use `decryptEvent({ eventB64 })` — the omitted key map and signing keys resolve from the session stores, and a key change that verifies is cached. `decryptEvent` never calls the hook, so send an event whose sender the chat may not have met through the batch call. Alternatively, cache `result.conversationKeys.keysByConversation[conversationId]` client-side (or `result.conversationKeys.keys`, for a batch of one conversation) and pass it as `conversationKeys`.

A server with many signed-in users keeps one chat per user and one hook function for all of them: see [Many users, many conversations](#many-users-many-conversations).

---

#### Conversation lifecycle — when to use which prepare method

These methods return a `PreparedConversationChange` (a conversation key,
encrypted participant keys, and action signatures). They differ in which
lifecycle action they sign:

| Scenario | Use | Then POST to |
|---|---|---|
| Start a one-to-one (first contact) | `prepareConversationKeyChange` — omit `conversationId` | `/2/chat/conversations/{recipientId}/keys` |
| Rotate an existing conversation's key (one-to-one or group) | `prepareConversationKeyChange` — pass the conversation id | `/2/chat/conversations/{id}/keys` |
| Create a group | `prepareGroupCreate` | `/2/chat/conversations/group/initialize` (mints the `g…` id), then `/2/chat/conversations/group` |
| Add members to a group | `prepareGroupMembersChange` | `/2/chat/conversations/{id}/members` |
| Remove members from a group | `prepareGroupMembersRemove` — pass the public keys of every member who stays, yours included | `/2/chat/conversations/{id}/members/remove` |

Each of these takes its members' public keys as `publicKeys`, or, with
`publicKeys` left out, reads them from the keys the chat has stored and
fetches the rest through the hook: see
[Public keys and the hook](#public-keys-and-the-hook).

The group methods are separate because they sign different events: a group
create must carry a `GroupChangeEvent.GroupCreate` signature and a member
add a `GroupChangeEvent.GroupMemberAddChange` signature — each **in addition
to** the conversation-key change signature, so both return two
`actionSignatures`. A member removal does the same, since it always rotates
the key: `GroupChangeEvent.GroupMemberRemoveChange`, a title and a
description change for each one passed, re-encrypted under the new key, then
the conversation-key change. A key rotation signs only the key change, so
`prepareConversationKeyChange` returns one.

A member removal posts its signatures on `/members/remove` together with
`group_key_rotation_data`: the new `conversation_key_version` and the
`conversation_participant_keys` for the members who stay.

After any of these, the conversation has a new key. With the key cache on
(`setCacheKeys`), the prepare call caches it as the conversation's newest
key, so the encrypt and prepare calls that follow use it without being
passed anything. Without the cache, store the returned `conversationKey`
and `conversationKeyVersion` and pass both to `encryptMessage` and the
other encrypt and prepare calls.

The key is cached when the prepare call returns. If the request it belongs
to fails, the conversation's other members never received that key: prepare
the change again and send that one, or pass the key to encrypt with
explicitly.

```typescript
const next = chat.encryptMessage({
  conversationId,
  text: "hello",
  conversationKey: prepared.conversationKey,
  conversationKeyVersion: prepared.conversationKeyVersion,
});
```

Two hygiene notes:

- **Verify recipient keys before wrapping.** The prepare methods encrypt the
  fresh conversation key to whatever public keys you pass; run
  `verifyKeyBinding` on fetched keys first, so a substituted identity key
  can't receive the conversation key. For stronger assurance, each party can
  call `getPublicKeyFingerprint()` on their own device and compare the values
  out-of-band.
- **Optional group fields normalize in core.** An empty-string title,
  description or avatar URL and a negative `ttlMsec` are treated as "not
  set", so every binding signs the same `null` whether it can express an
  absent value or only the FFI encodings of one. Titles and descriptions are
  signed encrypted, as base64, so a comma in them is fine. An avatar URL is
  signed as is: a member add's `currentAvatarUrl` or an avatar change's
  `newAvatarUrl` containing a comma is rejected at signing time (the signed
  payload is comma-joined with no escaping, so it could never verify).

**Signature versions follow the send format.** A chat signs every action at
signature version 7 while it sends v0 and at version 10 while it sends v1,
as X clients sign each event at the version their messages sign at; while it
sends v0, a member add that carries a description signs at version 8. A
conversation-key change never signs below the highest version of a key
change the chat has signed or verified in that conversation, which X
clients enforcing a key-change floor require, so decrypt a conversation's
key changes (`meta.conversation_key_events`) before you change its key. The
chat holds that floor in memory for its lifetime, so decrypt them again
after a restart. The
payloads below are the version-7 layouts. At version 10 each also carries
the components versions 8 through 10 add (a member add's description slot, a
group create's `group_type` and `ttl_msec`) and ends with
`,signature_version=10` ([CRYPTO.md](CRYPTO.md#verifying-newer-versions)).

---

#### prepare_conversation_key_change

**Recommended** — Generate, encrypt, and sign a conversation-key change in one call.

Use this to create a one-to-one conversation or rotate a conversation's key. The SDK:
1. Groups public keys by userId and picks the latest version per user
2. Generates a fresh conversation key (random 32 bytes) and a `conversationKeyVersion` (millisecond timestamp)
3. Encrypts the key for each participant (ECIES)
4. Signs the change so recipients can verify it came from the sender
5. Derives the conversation id for a one-to-one, or uses the id you pass for a group

Omit `conversationId` for a one-to-one and the SDK derives the canonical
`min:max` id from the two participants; pass the existing id for a group rotation.

`publicKeys` is optional. Without it, the call encrypts to the public keys
the chat has stored for `memberIds`, every participant with the sender
included, or for the two users of a one-to-one `conversationId`, and a
public-keys hook fetches the ones the chat lacks (see [Public keys and the
hook](#public-keys-and-the-hook)).

**Conversation-id input forms.** Everywhere a one-to-one conversation id is
accepted for signing (`encryptMessage`, `encryptReply`, reactions,
`prepareConversationKeyChange`), the SDK canonicalizes whatever form you hold:
the colon form (`A:B`), the hyphen form from listings and URL paths (`A-B`, in
either order), or just the other participant's bare user id (paired with the
sender, exactly as the backend derives it from the request path). All forms
sign identical bytes — the numeric-sorted `min:max` colon form carried in
events. Group ids (`g…`) and non-numeric ids pass through unchanged.

**Returns: `PreparedConversationChange`**

```typescript
// JS
interface PreparedConversationChange {
  conversationId: string;           // derived (one-to-one) or the id you passed
  conversationKey: Uint8Array;      // secret key bytes — excluded from JSON.stringify and requestBody
  conversationKeyVersion: string;   // version string
  conversationParticipantKeys: ConversationParticipantKey[];
  connectedAppConversationKeys?: ConversationParticipantKey[];  // non-self 1:1s only
  actionSignatures: ActionSignature[];
  restConversationId: string;       // dash-form ID for the X API URL path (A-B or g...)
  requestBody: Record<string, unknown>; // ready-to-POST snake_case JSON body (includes connected_app_conversation_keys when present, never conversation_key)
  skippedConnectedApps?: SkippedConnectedApp[]; // any invalid connected-app entries skipped
}
```

```python
# Python
{
    "conversation_id": "17380288:1491585161162473473",
    "conversation_key": b"...",
    "conversation_key_version": "171000...",
    "conversation_participant_keys": [ {"user_id": "111", "encrypted_conversation_key": "...", "public_key_version": "1"} ],
    "connected_app_conversation_keys": [ {"user_id": "900", "encrypted_conversation_key": "...", "public_key_version": "7"} ],  # present in non-self 1:1s when a participant has connected apps
    "action_signatures": [ {"message_id": "...", "message_event_signature": {"signature": "...", ...}, ...} ],
    "rest_conversation_id": "17380288-1491585161162473473",
    "request_body": { "conversation_key_version": "...", "conversation_participant_keys": [...], "action_signatures": [...] },
    # optional: "skipped_connected_apps": [ {"client_app_id": "app-1", "reason": "..."} ]
}
```

**Example — one-to-one creation / key rotation:**

```typescript
// 1. Prepare the key change (with a resolvePublicKeys hook set, publicKeys is fetched for you)
const result = await chat.prepareConversationKeyChangeAsync({
  conversationId: `${myId}:${recipientId}`,
});

// 2. Log any skipped broken connected-app entries (never blocks the 1:1)
if (result.skippedConnectedApps?.length) {
  console.warn("Skipped invalid connected apps:", result.skippedConnectedApps);
}

// 3. POST requestBody directly using restConversationId in the URL
await api.post(`/2/chat/conversations/${result.restConversationId}/keys`, result.requestBody);
```

For a group key rotation, set `conversationId` to the existing group's id,
then re-encrypt the group's avatar under the new key, as X clients do on
every rotation: encrypt the image with
[`encrypt_file_with_key`](#files-media), upload it, and send an [avatar
change](#prepare_group_avatar_change) naming the new key version.

---

#### prepare_group_create

Generate, encrypt, and sign a group **create**. Same return shape as
`prepare_conversation_key_change`; additionally takes the initial
`member_ids` and `admin_ids` lists and an optional title and TTL. Without
`public_keys`, the call encrypts to the stored public keys of `member_ids`
and `admin_ids` (see [Public keys and the hook](#public-keys-and-the-hook)).

The backend validates a group create as a pair of signed actions, so the
returned `actionSignatures` array carries **two** entries: a conversation-key
change (`ConversationKeyChangeEvent`) and the group create
(`GroupChangeEvent.GroupCreate`). Each signature's `encodedMessageEventDetail`
carries the corresponding event, ready to POST.

`title` is plaintext. The call encrypts it under the new conversation key
with XSalsa20-Poly1305, as
[`prepare_group_title_change`](#prepare_group_title_change) encrypts a
title, and the create signs and carries the ciphertext. The result adds it
encrypted, base64, as `encrypted_title` (`encryptedTitle` in JS), absent
when unset: send it as the request's `group_name`.

A create sets no avatar. Set one afterwards with
[`prepare_group_avatar_change`](#prepare_group_avatar_change), with the
image encrypted by [`encrypt_file_with_key`](#files-media) under the key the
create returns.

```python
prepared = chat.prepare_group_create(
    GroupCreateParams(public_keys, group_id, member_ids, admin_ids, title="Team")
)
api.post("/2/chat/conversations/group", {
    "conversation_id": group_id,
    "group_members": member_ids,
    "group_admins": admin_ids,
    "group_name": prepared["encrypted_title"],
    "conversation_key_version": prepared["conversation_key_version"],
    "conversation_participant_keys": prepared["conversation_participant_keys"],
    "action_signatures": prepared["action_signatures"],
})
```

A recipient's `decrypt_event` returns the create as `Created`, its `title` a
[`GroupText`](#grouptext) decrypted with the key for the
`conversation_key_version` the create names.

---

#### prepare_group_members_change

Generate, encrypt, and sign a group **member-add** change for the updated
roster. Same return shape as `prepare_conversation_key_change`; additionally
takes the new/current/admin/pending member id lists and the group's current
title, description, avatar, TTL, and screen-capture-blocking state, each
optional. Without `public_keys`, the call encrypts to the stored public keys
of `current_member_ids` and `new_member_ids` (see [Public keys and the
hook](#public-keys-and-the-hook)).

**Optional group-state fields (per binding):**

| Field | Rust | JS | Python | Go | JVM | .NET | Ruby | PHP |
|---|---|---|---|---|---|---|---|---|
| current_title | `Option<String>` | `currentTitle?: string \| null` | `current_title=None` | `CurrentTitle string` (empty = unset) | `String currentTitle` (null = unset) | `string? CurrentTitle` | `current_title: nil` | `?string $currentTitle = null` |
| current_avatar_url | `Option<String>` | `currentAvatarUrl?: string \| null` | `current_avatar_url=None` | `CurrentAvatarURL string` (empty = unset) | `String currentAvatarUrl` (null = unset) | `string? CurrentAvatarUrl` | `current_avatar_url: nil` | `?string $currentAvatarUrl = null` |
| current_description | `Option<String>` | `currentDescription?: string \| null` | `current_description=None` | `CurrentDescription string` (empty = unset) | `String currentDescription` (null = unset) | `string? CurrentDescription` | `current_description: nil` | `?string $currentDescription = null` |
| current_ttl_msec | `Option<i64>` | `currentTtlMsec?: number \| null` | `current_ttl_msec=None` | `CurrentTTLMsec *int64` (nil = unset) | `Long currentTtlMsec` (null = unset) | `long? CurrentTtlMsec` | `current_ttl_msec: nil` | `?int $currentTtlMsec = null` |
| current_screen_capture_blocking_enabled | `Option<bool>` | `currentScreenCaptureBlockingEnabled?: boolean \| null` | `current_screen_capture_blocking_enabled=None` | `CurrentScreenCaptureBlockingEnabled *bool` (nil = unset) | `Boolean currentScreenCaptureBlockingEnabled` (null = unset) | `bool? CurrentScreenCaptureBlockingEnabled` | `current_screen_capture_blocking_enabled: nil` | `?bool $currentScreenCaptureBlockingEnabled = null` |

Pass the group's current `screenCaptureBlockingEnabled` state when the group
has it set: the backend compares it against the signed value, so a member add
on a screen-capture-blocking group only validates when the flag is supplied.
Leave it absent/null when the group never enabled it — absent signs the `null`
sentinel, not `false`.

Like `prepare_group_create`, this returns **two** `actionSignatures`: a
conversation-key change (`ConversationKeyChangeEvent`) and the member add
(`GroupChangeEvent.GroupMemberAddChange`), each with its
`encodedMessageEventDetail` populated.

The add rotates the conversation key, so the group's title and description
move to the key it generates: `current_title` and `current_description` are
plaintext, and the call encrypts each under the new key, signs the
ciphertext in the member add, and returns it, base64, as `encrypted_title`
and `encrypted_description` (`encryptedTitle`, `encryptedDescription` in
JS), absent when unset. Both are included in `request_body` (as
`encrypted_title` and `encrypted_description`) when set so the body can be
POSTed directly. While
the chat sends v0, an add that carries a description signs at signature
version 8, the first whose member-add payload covers it, and any other add
at version 7; while it sends v1, every add signs at version 10.

```python
prepared = chat.prepare_group_members_change(
    GroupMembersChangeParams(
        public_keys, conversation_id, ["333"], member_ids, admin_ids, [],
        current_title=title, current_description=description,
    )
)
api.post(f"/2/chat/conversations/{conversation_id}/members", {
    "user_ids": ["333"],
    "encrypted_title": prepared["encrypted_title"],
    "encrypted_description": prepared["encrypted_description"],
    "conversation_key_version": prepared["conversation_key_version"],
    "conversation_participant_keys": prepared["conversation_participant_keys"],
    "action_signatures": prepared["action_signatures"],
})
```

`current_avatar_url` is the avatar's media URL, signed as is. The add
doesn't re-encrypt the image, which stays encrypted under the key it was
uploaded with, a key the new members never receive. X clients re-encrypt the
avatar on every key rotation: encrypt the image under the key the add
returns with [`encrypt_file_with_key`](#files-media), upload it, and send an
[avatar change](#prepare_group_avatar_change) naming the new key version.

---

#### prepare_group_members_remove

Sign a group member removal and rotate the conversation key, so the members
removed don't receive the key the group encrypts under next. Required:
`public_keys`, the identity keys of every member who stays, yours included,
in the same shape as `prepare_group_members_change`; `conversation_id`; and
`user_ids`, the members being removed. The call encrypts the new key to each
user's newest key version, and a member left out, you included, can't read
what the group sends under it; the SDK doesn't check that the list is
complete. A `public_keys` entry for someone being removed is rejected.
Without `public_keys`, name the members who stay, yourself included, in
`remaining_member_ids`: the call encrypts to their stored public keys (see
[Public keys and the hook](#public-keys-and-the-hook)).

The group's title and description are encrypted under the conversation key,
so a rotation re-encrypts them: pass the ones the group has, as plaintext,
in the optional `title` and `description` (Rust `with_title`,
`with_description`), and the call encrypts each under the new key. An empty
value is unset. The avatar is an image the app encrypts, so the call doesn't
re-encrypt it. X clients re-encrypt the avatar on every key rotation: once
the removal is sent, encrypt the image under the new key with
[`encrypt_file_with_key`](#files-media), upload it, and send an [avatar
change](#prepare_group_avatar_change) naming the new key version.

The call generates a new conversation key, encrypts it for the members who
stay, and returns a `PreparedConversationChange`: the new key and version,
the participant keys, and `action_signatures` in request order — the
removal, which names the new key version; a title and a description change
for each one passed, signed as
[`prepare_group_title_change`](#prepare_group_title_change) and
[`prepare_group_description_change`](#prepare_group_description_change) sign
them and marked as key-rotation re-encryptions (`for_key_rotation`), which
recipients' `decrypt_event` and `decrypt_events` drop rather than return as
changes (see [decrypt_events](#decrypt_events--batch-self-contained)); then
the conversation-key change. The key cache, when it is on, holds the new
key from this call; otherwise store the new key and version, and pass them
to the encrypt and prepare calls (see
[Conversation lifecycle](#conversation-lifecycle--when-to-use-which-prepare-method)).

Send that result as `POST /2/chat/conversations/{id}/members/remove`.
Prefer posting `prepared.request_body` (`prepared.requestBody` in JS/Java/PHP,
`prepared.RequestBody` in Go/.NET) directly to
`/2/chat/conversations/${prepared.rest_conversation_id}/members/remove` — it
already carries `user_ids`, `action_signatures`, and `group_key_rotation_data`
(`conversation_key_version`, `conversation_participant_keys`, and any
re-encrypted `encrypted_title` / `encrypted_description`) in the X API's
`snake_case` JSON shape.

```python
prepared = chat.prepare_group_members_remove(
    GroupMembersRemoveParams(
        remaining_public_keys, conversation_id, ["222"], title=title, description=description
    )
)
api.post(
    f"/2/chat/conversations/{prepared['rest_conversation_id']}/members/remove",
    prepared["request_body"],
)
```

```typescript
const prepared = chat.prepareGroupMembersRemove({
  publicKeys: remainingPublicKeys,
  conversationId,
  userIds: ["222"],
  title,
  description,
});
await api.post(
  `/2/chat/conversations/${prepared.restConversationId}/members/remove`,
  prepared.requestBody,
);
```

The removal signs the removed members. Its event also names the new key
version, which neither version 7 nor version 10 signs; the key change
signs it:

```text
GroupChangeEvent.GroupMemberRemoveChange,{message_id},{sender_id},{conversation_id},{user_ids...}
```

The key change is the same `ConversationKeyChangeEvent` payload
`prepare_conversation_key_change` signs, at the removal's version, or higher
when the chat has signed or verified a key change at a higher version in
that conversation.

The result does not carry a ratchet tree (`base64_encoded_key_rotation`) or
a rewrapped pin-key bundle (`rotated_pmk_bundle`).

---

#### prepare_group_leave

Sign leaving a group. Leave is a removal of the sender and does not rotate
the conversation key. `promote_admin_id`, when set, is the member who becomes
an admin — the caller chooses whom to promote.

`action_signatures` are the removal, whose event names
`conversation_key_version` when it is passed, then a `GroupAdminAddChange`
when `promote_admin_id` is set, then a `ConversationDeleteEvent` with no
further fields. Returns a `PreparedAction`.

```text
GroupChangeEvent.GroupMemberRemoveChange,{message_id},{sender_id},{conversation_id},{sender_id}
GroupChangeEvent.GroupAdminAddChange,{message_id},{sender_id},{conversation_id},{promote_admin_id}
ConversationDeleteEvent,{message_id},{sender_id},{conversation_id}
```

---

#### prepare_group_title_change

Encrypt a new group title and sign the change. Required: `conversation_id`
and `new_title`, the title as plaintext. The call encrypts it under the
conversation key with XSalsa20-Poly1305, the cipher messages use, and
resolves the key as `encrypt_message` does: the optional
`conversation_key` / `conversation_key_version` pair (Rust
`with_conversation_key`), or the key cache when both are omitted. The
`sender_id` / `signing_key_version` overrides resolve from the session
identity.

**Returns: `PreparedGroupMetadataChange`**

| Field | Meaning |
|---|---|
| `encrypted_value` | The title encrypted under the conversation key, base64: the value the request sends as the title |
| `conversation_key_version` | The version of the key it is encrypted under |
| `action_signatures` | One signature over the key version and the encrypted title |

```text
GroupChangeEvent.GroupTitleChange,{message_id},{sender_id},{conversation_id},{conversation_key_version},{encrypted_value}
```

```python
prepared = chat.prepare_group_title_change(GroupTitleChangeParams(conversation_id, "Team"))
# prepared["encrypted_value"], prepared["action_signatures"]
```

```typescript
const prepared = chat.prepareGroupTitleChange({ conversationId, newTitle: "Team" });
// prepared.encryptedValue, prepared.actionSignatures
```

A recipient's `decrypt_event` returns the change as `TitleChanged`, its
`new_title` a [`GroupText`](#grouptext) decrypted with the key for the
version the change names.

---

#### prepare_group_avatar_change

Sign a group avatar change. An avatar URL is not encrypted; the image is.
The app encrypts the image bytes under the conversation key with
[`encrypt_file_with_key`](#files-media), as X clients do, uploads them to the
group's media, and passes the image's media URL. Required:
`conversation_id` and `new_avatar_url`, that media URL, signed and sent as
is. `conversation_key_version` is the version of the key the image is
encrypted under; left out or empty, it is the version of the conversation's
newest key in the key cache, and the call fails with an invalid-state error
when the cache holds no key for the conversation. The `sender_id` /
`signing_key_version` overrides resolve from the session identity. Returns
a `PreparedAction`: one signature over the key version and the URL.

```text
GroupChangeEvent.GroupAvatarUrlChange,{message_id},{sender_id},{conversation_id},{conversation_key_version},{new_avatar_url}
```

```python
encrypted = chat.encrypt_file_with_key(
    EncryptFileWithKeyParams(image, keys[conversation_key_version])
)
# … upload `encrypted` to the group's media; avatar_url is its media URL …
prepared = chat.prepare_group_avatar_change(
    GroupAvatarChangeParams(conversation_id, avatar_url, conversation_key_version)
)
# prepared["action_signatures"]
```

A recipient's `decrypt_event` returns it as `AvatarChanged` with
`new_avatar_url` and `conversation_key_version`: the image to download and
the version of the key that decrypts it, with
[`decrypt_file_with_key`](#files-media):

```python
change = group_change["change"]
image = chat.decrypt_file_with_key(
    DecryptFileWithKeyParams(downloaded, keys[change["conversation_key_version"]])
)
```

The image stays under the key it was encrypted with until an avatar change
names another. X clients re-encrypt the avatar under the new conversation key
on every key rotation (a member add or removal, or a group's key change), so
after a rotation encrypt the image again under the new key, upload it, and
send an avatar change naming the new key version.

---

#### prepare_group_description_change

Encrypt a new group description and sign the change. Required:
`conversation_id` and `new_description`, the description as plaintext. The
key resolves, and the result is shaped, as for
[`prepare_group_title_change`](#prepare_group_title_change):

```text
GroupChangeEvent.GroupDescriptionChange,{message_id},{sender_id},{conversation_id},{conversation_key_version},{encrypted_value}
```

A recipient's `decrypt_event` returns it as `DescriptionChanged`, its
`new_description` a [`GroupText`](#grouptext) like a title change's
`new_title`.

---

#### prepare_group_admins_add

Sign adding group admins. `user_ids` are the admins being added, in the
order they are signed. Returns one `PreparedAction` signature, over:

```text
GroupChangeEvent.GroupAdminAddChange,{message_id},{sender_id},{conversation_id},{user_ids...}
```

---

#### prepare_group_admins_remove

Sign removing group admins. Same shape as `prepare_group_admins_add`:

```text
GroupChangeEvent.GroupAdminRemoveChange,{message_id},{sender_id},{conversation_id},{user_ids...}
```

---

#### prepare_group_invite_enable

Sign enabling a group invite. `invite_url` is required. An omitted
`expires_at_msec` or `affiliate_id` — and a negative expiry or an empty
affiliate id — signs the literal `null`. Returns one `PreparedAction`
signature, over:

```text
GroupChangeEvent.GroupInviteEnable,{message_id},{sender_id},{conversation_id},{invite_url},{expires_at_msec|null},{affiliate_id|null}
```

---

#### prepare_group_invite_disable

Sign disabling a group invite. `disabled_by` is the member turning it off
and defaults to the sender. Returns one `PreparedAction` signature, over:

```text
GroupChangeEvent.GroupInviteDisable,{message_id},{sender_id},{conversation_id},{disabled_by}
```

---

#### prepare_group_join_request

Sign a request to join a group. `requesting_user_id` defaults to the sender.
Pass optional `token` (`Token` in Go and .NET) to include the invite token in
`request_body` so the body can be posted directly as is; the invite token is
not part of the signature.
Returns one `PreparedAction` signature, over:

```text
GroupChangeEvent.GroupJoinRequest,{message_id},{sender_id},{conversation_id},{requesting_user_id}
```

---

#### prepare_group_join_reject

Sign rejecting join requests. `user_ids` are the rejected users, in the
order they are signed. Returns one `PreparedAction` signature, over:

```text
GroupChangeEvent.GroupJoinReject,{message_id},{sender_id},{conversation_id},{user_ids...}
```

---

#### prepare_message_ttl_change

Sign a message-TTL change. The signature covers `ttl_msec` only. A negative
TTL is rejected. Returns one `PreparedAction` signature, over:

```text
ConversationMetadataChangeEvent.MessageDurationChange,{message_id},{sender_id},{conversation_id},{ttl_msec}
```

---

#### prepare_message_ttl_remove

Sign clearing a conversation's message TTL. The signature has no fields
after the conversation id. Returns one `PreparedAction` signature, over:

```text
ConversationMetadataChangeEvent.MessageDurationRemove,{message_id},{sender_id},{conversation_id}
```

---

#### prepare_conversation_mute

Sign muting or unmuting a conversation for the signer alone.
`ConversationMuteParams` requires `conversation_id` (a group id, or a
one-to-one id in `A:B` or `A-B` form, or the other member's bare user id) and
`muted`: `true` signs a mute, `false` an unmute.

Mute state is personal, so the event is not sent in the muted conversation:
X sends it in the signer's own self conversation, `{sender_id}:{sender_id}`,
with the muted conversation as the one id of its `MuteConversation` (or
`UnmuteConversation`) change. The id is signed in canonical form, a
one-to-one as `min:max`. Send the `PreparedAction`'s `action_signatures` with
a mute or unmute request that names the conversation in that same form: the
backend builds the event from the request's ids and accepts the signature
only if its encoded event matches. Returns one `PreparedAction` signature,
over:

```text
ConversationMetadataChangeEvent.MuteConversation,{message_id},{sender_id},{sender_id}:{sender_id},{conversation_id}
ConversationMetadataChangeEvent.UnmuteConversation,{message_id},{sender_id},{sender_id}:{sender_id},{conversation_id}
```

```rust
// Rust
let mute = chat.prepare_conversation_mute(&ConversationMuteParams::new(conversation_id, true))?;
let unmute = chat.prepare_conversation_mute(&ConversationMuteParams::new(conversation_id, false))?;
// mute.action_signatures / unmute.action_signatures: one entry each
```

```typescript
// JS
const mute = chat.prepareConversationMute({ conversationId, muted: true });
const unmute = chat.prepareConversationMute({ conversationId, muted: false });
// mute.actionSignatures / unmute.actionSignatures: one entry each
```

```python
# Python
from chat_xdk import ConversationMuteParams

mute = chat.prepare_conversation_mute(ConversationMuteParams(conversation_id, True))
unmute = chat.prepare_conversation_mute(ConversationMuteParams(conversation_id, False))
# mute["action_signatures"] / unmute["action_signatures"]: one entry each
```

```go
// Go — Muted false, the zero value, signs an unmute
mute, err := chat.PrepareConversationMute(chatxdk.ConversationMuteParams{
    ConversationID: conversationID,
    Muted:          true,
})
unmute, err := chat.PrepareConversationMute(chatxdk.ConversationMuteParams{
    ConversationID: conversationID,
    Muted:          false,
})
// mute.ActionSignatures / unmute.ActionSignatures: one entry each
```

```java
// JVM
PreparedAction mute = chat.prepareConversationMute(new ConversationMuteParams(conversationId, true));
PreparedAction unmute = chat.prepareConversationMute(new ConversationMuteParams(conversationId, false));
// mute.actionSignatures / unmute.actionSignatures: one entry each
```

```csharp
// .NET
PreparedAction mute = chat.PrepareConversationMute(new ConversationMuteParams(conversationId, muted: true));
PreparedAction unmute = chat.PrepareConversationMute(new ConversationMuteParams(conversationId, muted: false));
// mute.ActionSignatures / unmute.ActionSignatures: one entry each
```

```ruby
# Ruby
mute = chat.prepare_conversation_mute(ChatXdk::ConversationMuteParams.new(conversation_id: conversation_id, muted: true))
unmute = chat.prepare_conversation_mute(ChatXdk::ConversationMuteParams.new(conversation_id: conversation_id, muted: false))
# mute.action_signatures / unmute.action_signatures: one entry each
```

```php
// PHP
$mute = $chat->prepareConversationMute(new ConversationMuteParams($conversationId, true));
$unmute = $chat->prepareConversationMute(new ConversationMuteParams($conversationId, false));
// $mute->actionSignatures / $unmute->actionSignatures: one entry each
```

`decrypt_events` and `decrypt_event` verify the event, delivered in the self
conversation, and return it as a `SettingsChange` of `muted` or `unmuted`.

---

#### prepare_screen_capture

Sign one screen-capture setting. `change` is a `ScreenCaptureChange`:

| Value | Signed event |
|---|---|
| `BlockingEnabled` (`blockingEnabled` in JS) | `ConversationMetadataChangeEvent.EnableScreenCaptureBlocking` |
| `BlockingDisabled` | `ConversationMetadataChangeEvent.DisableScreenCaptureBlocking` |
| `DetectionEnabled` | `ConversationMetadataChangeEvent.EnableScreenCaptureDetection` |
| `DetectionDisabled` | `ConversationMetadataChangeEvent.DisableScreenCaptureDetection` |

Blocking names are the events X clients sign. Detection names are the event
names this SDK's verifier reconstructs. Each signature has no fields after
the conversation id. Returns one `PreparedAction`.

```text
ConversationMetadataChangeEvent.EnableScreenCaptureBlocking,{message_id},{sender_id},{conversation_id}
```

Every new params type takes optional `sender_id` and `signing_key_version`,
resolved from `set_identity` when omitted. A one-to-one id is signed in its
canonical colon form. Any signed component that contains a comma is rejected.

---

#### prepare_conversation_archive

Sign archiving or unarchiving a conversation. `ConversationArchiveParams`
requires `conversation_id` (a group id, or a one-to-one id in `A:B` or `A-B`
form) and `archived`: `true` signs an archive, `false` an unarchive. It works
for groups and one-to-one conversations alike. Send the `PreparedAction`'s
`action_signatures` (or `request_body`) to
`POST /2/chat/conversations/{id}/archive` (archive) or
`POST /2/chat/conversations/{id}/unarchive` (unarchive; legacy
`DELETE /2/chat/conversations/{id}/archive` is also accepted).

The event is a `ConversationMetadataChangeEvent` whose `ArchiveConversation`
(or `UnarchiveConversation`) change has no conversation ids set, as X clients
sign it, so the signature has no fields after the conversation id. Returns one
`PreparedAction` signature, over:

```text
ConversationMetadataChangeEvent.ArchiveConversation,{message_id},{sender_id},{conversation_id}
ConversationMetadataChangeEvent.UnarchiveConversation,{message_id},{sender_id},{conversation_id}
```

```rust
let archive = chat.prepare_conversation_archive(&ConversationArchiveParams::new(conversation_id, true))?;
let unarchive = chat.prepare_conversation_archive(&ConversationArchiveParams::new(conversation_id, false))?;
// archive.action_signatures, unarchive.action_signatures
```

```typescript
const archive = chat.prepareConversationArchive({ conversationId, archived: true });
const unarchive = chat.prepareConversationArchive({ conversationId, archived: false });
// archive.actionSignatures, unarchive.actionSignatures
```

```python
archive = chat.prepare_conversation_archive(ConversationArchiveParams(conversation_id, True))
unarchive = chat.prepare_conversation_archive(ConversationArchiveParams(conversation_id, False))
# archive["action_signatures"], unarchive["action_signatures"]
```

```go
archive, err := chat.PrepareConversationArchive(chatxdk.ConversationArchiveParams{
    ConversationID: conversationID,
    Archived:       true,
})
unarchive, err := chat.PrepareConversationArchive(chatxdk.ConversationArchiveParams{
    ConversationID: conversationID,
    Archived:       false,
})
// archive.ActionSignatures, unarchive.ActionSignatures
```

```java
PreparedAction archive = chat.prepareConversationArchive(new ConversationArchiveParams(conversationId, true));
PreparedAction unarchive = chat.prepareConversationArchive(new ConversationArchiveParams(conversationId, false));
// archive.actionSignatures, unarchive.actionSignatures
```

```csharp
var archive = chat.PrepareConversationArchive(new ConversationArchiveParams(conversationId, true));
var unarchive = chat.PrepareConversationArchive(new ConversationArchiveParams(conversationId, false));
// archive.ActionSignatures, unarchive.ActionSignatures
```

```ruby
archive = chat.prepare_conversation_archive(ChatXdk::ConversationArchiveParams.new(conversation_id: conversation_id, archived: true))
unarchive = chat.prepare_conversation_archive(ChatXdk::ConversationArchiveParams.new(conversation_id: conversation_id, archived: false))
# archive.action_signatures, unarchive.action_signatures
```

```php
$archive = $chat->prepareConversationArchive(new ConversationArchiveParams($conversationId, true));
$unarchive = $chat->prepareConversationArchive(new ConversationArchiveParams($conversationId, false));
// $archive->actionSignatures, $unarchive->actionSignatures
```

`decrypt_events` and `decrypt_event` verify an archive or unarchive event and
return it as a `SettingsChange` of `archived` or `unarchived`. If the event's
id list is set, the verifier signs those ids after the conversation id.

---

#### prepare_conversation_delete

Sign deleting a conversation for the signer alone. `ConversationDeleteParams`
requires `conversation_id` (a group id, or a one-to-one id in `A:B` or `A-B`
form), plus optional `sender_id` and `signing_key_version`. It works for groups
and one-to-one conversations in a direct session, and for non-self 1:1
conversations and groups (with explicit `sender_id`) in connected-app mode. Post the `PreparedAction`'s `request_body`
(carrying `action_signatures`) to
`POST /2/chat/conversations/{rest_conversation_id}/delete`.

```rust
let deleted = chat.prepare_conversation_delete(&ConversationDeleteParams::new(conversation_id))?;
// deleted.action_signatures, deleted.request_body, deleted.rest_conversation_id
```

```typescript
const deleted = chat.prepareConversationDelete({ conversationId });
// or in connected-app mode with resolvePublicKeys:
const deletedAsync = await appChat.prepareConversationDeleteAsync({ conversationId });
```

```python
deleted = chat.prepare_conversation_delete(ConversationDeleteParams(conversation_id))
# deleted["action_signatures"], deleted["request_body"], deleted["rest_conversation_id"]
```

```go
deleted, err := chat.PrepareConversationDelete(chatxdk.ConversationDeleteParams{
    ConversationID: conversationID,
})
// deleted.ActionSignatures, deleted.RequestBody, deleted.RestConversationID
```

```java
PreparedAction deleted = chat.prepareConversationDelete(new ConversationDeleteParams(conversationId));
// deleted.actionSignatures, deleted.requestBody, deleted.restConversationId
```

```csharp
var deleted = chat.PrepareConversationDelete(new ConversationDeleteParams(conversationId));
// or in connected-app mode with ResolvePublicKeys:
var deletedAsync = await appChat.PrepareConversationDeleteAsync(new ConversationDeleteParams(conversationId));
```

```ruby
deleted = chat.prepare_conversation_delete(ChatXdk::ConversationDeleteParams.new(conversation_id: conversation_id))
# deleted.action_signatures, deleted.request_body, deleted.rest_conversation_id
```

```php
$deleted = $chat->prepareConversationDelete(new ConversationDeleteParams($conversationId));
// $deleted->actionSignatures, $deleted->requestBody, $deleted->restConversationId
```

`decrypt_events` and `decrypt_event` verify a conversation delete event and
return it as a `ConversationDeleted` event (`clear_all_messages: false`).

---

#### extract_conversation_keys

Scans an array of raw events for KeyChange events and decrypts the conversation keys from them.

**Params:**

| Param | JS | Python | Rust | Go | JVM | .NET | Ruby | PHP |
|---|---|---|---|---|---|---|---|---|
| events | `string[]` | `list[str]` | `&[&str]` | `[]string` | `List<String>` | `IEnumerable<string>` | `Array<String>` | `list<string>` |

**Returns: `ConversationKeyResult`**

```typescript
// JS
interface ConversationKeyResult {
  keys: { [version: string]: Uint8Array };  // version → raw conversation key
  keysByConversation: { [conversationId: string]: { [version: string]: Uint8Array } };
  latestVersion: string | null;             // the batch's one conversation's version, else null
  latestVersions: { [conversationId: string]: string };  // each conversation's version
}
```

```python
# Python
{
    "keys": { "1": b"...", "2": b"..." },   # version → raw bytes
    "keys_by_conversation": { "111:222": { "1": b"...", "2": b"..." } },
    "latest_version": "2",                   # or None
    "latest_versions": { "111:222": "2" },   # conversation id → its version
}
```

The result has two views of the same data. `keys_by_conversation` and
`latest_versions` are keyed by conversation id; `keys` and `latest_version`
leave the conversation id out, for a batch whose events all belong to one
conversation.

| Field | Keyed by | Holds |
|---|---|---|
| `keys_by_conversation` | conversation id, then key version | Each key under the conversation of the key change that carries it. |
| `keys` | key version | Every key of the batch. A version that key changes of more than one conversation carry is left out: a lookup by version alone cannot say which conversation's key it wants. |
| `latest_versions` | conversation id | The version to encrypt with in each conversation. |
| `latest_version` | — | That version when every event of the batch belongs to one conversation. Null for a batch whose events belong to more than one conversation. |

Conversation ids have the form events carry (the `conversation_id` of a
decrypted event): a group's `g…` id, and a one-to-one's two user ids ordered
numerically and colon-separated (`111:222`). If you hold a one-to-one's id in
the hyphen form of a URL path, or as the other user's id, convert it before a
lookup.

When key changes of one conversation carry different keys at one version,
as two members who rotate the key at once write them, the version's key is
the key of the one sequenced last, the one the conversation keys endpoint
returns. `decrypt_events` also decrypts the messages sealed under the other
one (see [Key changes that share a key version](#key-changes-that-share-a-key-version)).

This call checks no signature: its versions are the highest in the batch,
verified or not. For the version to encrypt with, use `decrypt_events`, which
reports only versions whose key change verified. This call does not report
the key changes it skips either; `decrypt_events` does, in
`undecryptable_key_changes`.

---

#### decrypt_events — batch, self-contained

Decrypts multiple events in one call. Handles everything internally:
1. First pass: extracts conversation keys from any KeyChange events in the array
2. Second pass: for each event, extracts the sender ID, filters signing keys by `userId`, and decrypts

**Params: `DecryptEventsParams`**

| Field | JS | Python | Rust | Go | JVM | .NET | Ruby | PHP | Description |
|---|---|---|---|---|---|---|---|---|---|
| events | `events: string[]` | `events: list[str]` | `events: Vec<String>` | `Events []string` | `List<String> events` | `IReadOnlyList<string> Events` | `events: Array<String>` | `list<string> $events` | All base64-encoded raw events. **Must include KeyChange events** — without them, messages depending on those keys will land in `errors`. The events endpoint returns KeyChange events in **`meta.conversation_key_events`**, separate from the `data` array; concatenate both into this field. |
| signing_keys | `signingKeys?: SigningKeyEntry[] \| null` | `signing_keys: list[dict] \| None` (keyword) | `signing_keys: Option<Vec<SigningKeyEntry>>` | `SigningKeys []SigningKeyEntry` (nil = unset) | `List<SigningKeyEntry> signingKeys` (null = unset) | `IReadOnlyList<SigningKeyEntry>? SigningKeys` | `signing_keys: Array<SigningKeyEntry> \| nil` | `?array $signingKeys = null` | Signing keys for **all participants**, including every member who **signed a key change** in the batch, whether or not that member sent a message in it (see [Signing keys for key changes](#signing-keys-for-key-changes)). The SDK extracts each event's `senderId` internally and filters to the matching keys. Leaving it unset (or empty) falls back to the stored signing keys (`setSigningKeys`, `addSigningKeys`, `addPublicKeys`), and a public-keys hook then fetches the ones the batch lacks; if none are stored either, under the default reject-unverified policy every **signed** event fails decryption and lands in `errors`. Only after `setRejectUnverified(false)` are such events returned with `verified: false`. |

**Returns: `DecryptEventsResult`.** An event that fails is collected in
`errors` rather than thrown; the call throws (raises) only for invalid params,
such as a malformed signing key entry. `events` holds the events that
decrypted, of every event type.

`conversation_keys` is a `ConversationKeyResult`, as
[extract_conversation_keys](#extract_conversation_keys) returns it, with
verified versions:

- `latest_versions` maps each conversation of the batch to the version to
  encrypt with there: the newest version whose key change verified, monotonic
  for the chat's lifetime. A conversation without a verified key change has
  no entry.
- `latest_version` is that version when every event of the batch belongs to
  one conversation, and null until that conversation has one. It is null for
  a batch whose events belong to more than one conversation, whichever of
  them have a verified version: the value names no conversation, so for any
  other conversation of the batch it would be the wrong key version. Read
  `latest_versions[conversation_id]`.
- `keys_by_conversation` holds each key under the conversation of its key
  change. `keys` holds the batch's keys by version alone; a version that two
  conversations of the batch both use is left out of it. The SDK decrypts
  each message with its own conversation's key either way.

The key cache (`set_cache_keys`) is per conversation, and keeps the key of
every key change that verified, not only the newest.

Four more fields say what the call could not use. Like `errors`, each is a
map keyed by an index, as a string in the bindings where `errors` is, and
empty when it has nothing to report:

| Field | Keyed by | One entry per |
|---|---|---|
| `errors` | event index | Event left out of `events`. |
| `unverified_key_changes` | event index | Key change whose key this identity decrypted but whose signature did not verify. |
| `undecryptable_key_changes` | event index | Key change whose conversation key this identity could not decrypt. |
| `rejected_signing_keys` | signing key index | Signing key the call left out because its identity binding does not verify. |
| `missing_signing_keys` | event index | Event, of any signed type, whose sender's signing key was not among the signing keys the call verified with. |

An entry of `unverified_key_changes` has:

| Field | Meaning |
|---|---|
| `reason` | `MissingSigningKey`: none of the signing keys the call verified with is the sender's at the key version the signature names. `RejectedSigningKey`: that key was among the signing keys, but its identity binding does not verify, so the call left it out; it is in `rejected_signing_keys`, and fetching the same entry again changes nothing. `InvalidSignature`: the signature does not verify against the sender's signing key. `Unverifiable`: the key change carries no signature, or one the SDK cannot check (an unsupported signature version, or one below 6, the first whose payload a recipient can rebuild). |
| `key_dropped` | Whether the key was dropped. A dropped key decrypts nothing: every message of its conversation sealed under it lands in `errors`. Another key change that carries a different key at the same version keeps its own (see [Key changes that share a key version](#key-changes-that-share-a-key-version)). A key that was kept decrypts messages, but never becomes the version to encrypt with. |
| `conversation_id` | The conversation the key change belongs to. |
| `conversation_key_version` | The conversation key version the key change carries. |
| `sender_id` | The user who signed the key change: the member who made it. |
| `public_key_version` | The version of that user's signing key the signature names. |

An entry of `undecryptable_key_changes` has `conversation_id`,
`conversation_key_version`, `sender_id` and a `reason`:

| Reason | Meaning | What to do |
|---|---|---|
| `Locked` | No identity key is loaded. | Load or unlock the keys, then decrypt again. |
| `NotARecipient` | The key change holds no key for this chat's user, the user `set_identity` names (without a session identity: it holds no key at all). | Nothing: the user was not a member when the key change was made, and its messages are not theirs to read. |
| `OtherKeyVersion` | The key change holds keys for this chat's user (without a session identity: for some user), but none at this chat's key version. | Check the key version given to `set_identity` or `import_keys`. If it is right, the key change was made for an earlier registration of the user's keys, which this device does not hold. |
| `DecryptionFailed` | A key the key change holds for this chat's key version does not decrypt under the loaded identity key. | The loaded private key is not the one registered at that version: load the right keys. |

Such a key change gives the batch no key, so each message of its conversation
under its key version lands in `errors`, with a message that names the key
change and the reason. Expect entries for history from before the user joined
a group; they matter when a message you need is among those errors.

An entry of `rejected_signing_keys` has the `user_id` and
`public_key_version` of the signing key, and its key is the entry's index in
the signing keys the call verified with: its `signing_keys`, or the stored
ones when it was given none. A signing key is rejected when a present `identity_public_key_signature` is not
its signature over its `identity_public_key`, or when either public key is
malformed (for user keys only, an absent or empty
`identity_public_key_signature` is accepted when both public keys decode as
valid P-256 keys; connected-app keys always require a valid binding signature).
Check that the entry carries the fields the X API returned, each in the right
place; if it does, the key the API returned for that user is invalid or unbound,
and events signed with it must not be trusted.

An entry of `missing_signing_keys` has the `user_id` of the event's sender
and the `public_key_version` its signature names: the key to fetch. Under
the default reject-unverified policy the event is also in `errors`;
otherwise it is in `events`, unverified. A key change listed here is also in
`unverified_key_changes`, with reason `MissingSigningKey`, when this chat
decrypted its key. `missing_public_keys(result)` reads the users to fetch
from this map (see [Public keys and the hook](#public-keys-and-the-hook)).

JS spells the fields in camelCase and the reasons in camelCase too
(`'missingSigningKey'`, `'notARecipient'`). Python, Go and the C ABI carry
each reason as the string above (Go as constants named for it, such as
`UnverifiedKeyChangeMissingSigningKey` and
`UndecryptableKeyChangeNotARecipient`); Rust, .NET and the JVM as the
`UnverifiedKeyChangeReason` and `UndecryptableKeyChangeReason` enums.

##### Signing keys for key changes

A key change is signed by the member who made it: the member who created the
conversation, added or removed someone, or rotated the key. That member need
not have written any message in the batch, and the events endpoint returns
key changes as opaque base64 in `meta.conversation_key_events`, so collecting
signing keys from the senders of the messages you see is not enough.

A key change sequenced since late June 2026 (`sequence_id` ≥
`2070276095283454002`) must verify for its key to be used. If it does not,
under either reject-unverified setting, its key is dropped: the key change is
in `unverified_key_changes` with `key_dropped: true`, and each message under
that key lands in `errors`, with a message that names the key change and why
it did not verify. Older key changes, and those signed below
signature version 6, keep their key, so stored history stays readable, but an
unverified one still never sets the version to encrypt with.

To get the keys, fetch the member's public keys from the X API
(`GET /2/users/{id}/public_keys`). The simplest way is a hook: set
`resolve_public_keys` once and the SDK fetches what a batch lacks (see
[Public keys and the hook](#public-keys-and-the-hook)):

```typescript
const chat = await createChat({
  // GET /2/users/{id}/public_keys for each user; return the records as they are
  resolvePublicKeys: async (userIds) =>
    Object.fromEntries(await Promise.all(userIds.map(async (id) => [id, await fetchPublicKeys(id)]))),
});
const result = await chat.decryptEventsAsync({ events });
for (const [index, change] of Object.entries(result.unverifiedKeyChanges)) {
  // rejectedSigningKey, invalidSignature or unverifiable: the same on a retry
  console.warn(`key change ${index} did not verify: ${change.reason}`);
}
```

Without a hook, either pass the keys of every member of the conversation as
`signing_keys`, or decrypt, ask `missing_public_keys(result)` whose keys the
batch lacked, add them with `add_public_keys`, and decrypt again.

`RejectedSigningKey`, `InvalidSignature` and `Unverifiable` do not change on
a retry with the same keys. `InvalidSignature` also results from passing the
wrong user's keys under the signer's user id, so check the entries you passed
before treating the key change as forged.

##### Key changes that share a key version

Two members who rotate a conversation's key at the same moment each write a
key change at the same `conversation_key_version`, with different keys, and
the messages that follow are sealed under either. `decrypt_events` handles a
batch that holds both:

- Each key change is verified over the key it carries itself. One that does
  not verify loses its own key only; the other keeps its key.
- A message, or a group title or description, decrypts under whichever of
  the version's kept keys opens it.
- `conversation_keys` still holds one key per version: the key of the key
  change that verified and is sequenced last (the highest `sequence_id`), the
  one the conversation keys endpoint returns. It is the key to encrypt with.

With the key cache on (`set_cache_keys`), the cache keeps the other verified
keys too, so `decrypt_event` reads a message under any of them, with an empty
key map or with the one-key-per-version map of a batch result. Without the
cache, `decrypt_event` has the keys of its key map only.

This needs the key changes themselves, which the events endpoint returns in
`meta.conversation_key_events`. The conversation keys endpoint and the Account
Activity API hold one key change per version, the last one written, so a
message sealed under the other key cannot be decrypted from them alone.
Reply previews and `decrypt_file` use the version's one key.

##### Key-rotation re-encryptions

A member removal re-encrypts the group's title and description under the
new key, as title and description changes marked `for_key_rotation`. They
aren't changes, so decrypt drops them under either reject-unverified
setting, after verifying them, as it drops an unverified event: each is
left out of `events` and recorded in `errors`, with a message that says it
is a key-rotation re-encryption. The removal itself, its key change, avatar
changes and every title or description change without the mark decrypt as
usual.

```typescript
// JS
interface DecryptEventsResult {
  events: DecryptedEvent[];                 // the events that decrypted, of every type
  conversationKeys: ConversationKeyResult;  // extracted keys (cache these)
  errors: { [index: string]: string };      // event index (string key) → error message
  unverifiedKeyChanges: { [index: string]: UnverifiedKeyChange };        // by event index
  undecryptableKeyChanges: { [index: string]: UndecryptableKeyChange };  // by event index
  rejectedSigningKeys: { [index: string]: RejectedSigningKey };          // by signing key index
  missingSigningKeys: { [index: string]: MissingSigningKey };            // by event index
}

interface DecryptedEvent {
  event: Event;           // the decrypted event (same type as decryptEvent returns)
  originalB64?: string;   // the raw input string, for reference
}

interface UnverifiedKeyChange {
  reason: 'missingSigningKey' | 'rejectedSigningKey' | 'invalidSignature' | 'unverifiable';
  keyDropped: boolean;              // true: its key decrypts nothing in this batch
  conversationId: string | null;
  conversationKeyVersion: string;
  senderId: string | null;          // the member who made the key change
  publicKeyVersion: string | null;  // the version of that member's signing key
}

interface UndecryptableKeyChange {
  reason: 'locked' | 'notARecipient' | 'otherKeyVersion' | 'decryptionFailed';
  conversationId: string | null;
  conversationKeyVersion: string;
  senderId: string | null;
}

interface RejectedSigningKey {
  userId: string;
  publicKeyVersion: string;
}
```

```python
# Python
{
    "events": [
        { "event": { "type": "Message", ... }, "original_b64": "SGVsbG8..." },
        ...
    ],
    "conversation_keys": {
        "keys": { ... },
        "keys_by_conversation": { "g123": { ... } },
        "latest_version": "3",
        "latest_versions": { "g123": "3" },
    },
    "errors": { "2": "Missing conversation key for version 4" },
    "unverified_key_changes": {
        "0": {
            "reason": "MissingSigningKey",   # or "RejectedSigningKey", "InvalidSignature", "Unverifiable"
            "key_dropped": True,
            "conversation_id": "g123",
            "conversation_key_version": "4",
            "sender_id": "111",
            "public_key_version": "2",
        }
    },
    "undecryptable_key_changes": {
        "1": {
            "reason": "NotARecipient",   # or "Locked", "OtherKeyVersion", "DecryptionFailed"
            "conversation_id": "g123",
            "conversation_key_version": "1",
            "sender_id": "111",
        }
    },
    "rejected_signing_keys": {
        "3": { "user_id": "222", "public_key_version": "1" },
    },
    "missing_signing_keys": {
        "5": { "user_id": "333", "public_key_version": "2" },
    },
}
```

**Rule out caller input first.** Two causes of
`Message encrypted with key version '…' but no matching key found` are fixed
by calling again with more input:

- The KeyChange events were left out of the batch (they arrive in
  `meta.conversation_key_events`, not `data` — see the events argument
  above). Re-batch with the key events included.
- The key change is in the batch but its signer's keys were not among the
  signing keys, so its key was dropped. The error then continues `the key
  change for that version, event N of the batch, did not verify, so its key
  was dropped: no signing key for sender … at public_key_version …`, and
  `unverified_key_changes` holds the key change with reason
  `MissingSigningKey`. Add that user's public keys and decrypt again (see
  [Signing keys for key changes](#signing-keys-for-key-changes)).

A third cause is fixed by loading the right keys or identity: the key change
is in the batch but this chat could not decrypt its key. The error then
continues `the key change for that version, event N of the batch, holds no
key this chat can decrypt: …`, and `undecryptable_key_changes` holds the key
change with the reason. `Locked`, `OtherKeyVersion` and `DecryptionFailed`
point at the chat's keys or key version; `NotARecipient` is permanent.

`… could not be verified: no signing key for sender … at public_key_version …`
on any event is the same input problem for that event's sender: pass that
user's public keys as signing keys. `… could not be verified: the signing key
given for sender … at public_key_version … was rejected: its identity binding
does not verify` means the key was passed and left out: see
`rejected_signing_keys`.

**The remaining per-event errors are permanent.** Signatures are immutable and
verified by rebuilding the signed payload from the event, so an event whose
signature was produced from the wrong input (or never signed at all) fails
verification on every future load — it cannot be healed by retrying,
refreshing keys, or any API call. Treat these as tombstones, not transient
failures:

| Error | Meaning |
|---|---|
| `… could not be verified: the event carries no signature` on a KeyChange | The key change was never signed. Sequenced before late June 2026, its key still decrypts messages, but never becomes the version to encrypt with; sequenced since, its key is dropped. |
| `ECDSA mismatch: key_version=…` | The signer fed different bytes into the signature than the event carries (e.g. a non-canonical conversation id), or the signing key passed for the sender is not the one that signed. |
| `Message encrypted with key version '…' but no matching key found` (key events included in the batch, no key change named) | No key change of the message's conversation in the batch names that version. |
| `KeyChange signature could not be verified: it signs the conversation key, which this chat could not decrypt from the event` | The key change is in `undecryptable_key_changes`: its signature covers a key this chat cannot decrypt, so it cannot be checked. Permanent for `NotARecipient`. |

New messages are unaffected: rotating the key starts a clean, verifiable
history from that point forward. (Verifiability only — rotation does not
retroactively protect earlier messages if a key was compromised; see the
forward-secrecy note in [CRYPTO.md](CRYPTO.md#known-limitations).)

**JS example:**
```typescript
// Fetch all events from the API
const rawEvents: string[] = await fetchConversationEvents(conversationId);

// Fetch signing keys for all participants (pass the X API response through directly)
const signingKeys: SigningKeyEntry[] = [
  { userId: "111", publicKeyVersion: "1", publicKey: "BASE64...", identityPublicKey: "BASE64...", identityPublicKeySignature: "BASE64..." },
  { userId: "111", publicKeyVersion: "2", publicKey: "BASE64...", identityPublicKey: "BASE64...", identityPublicKeySignature: "BASE64..." },
  { userId: "222", publicKeyVersion: "1", publicKey: "BASE64...", identityPublicKey: "BASE64...", identityPublicKeySignature: "BASE64..." },
];

const result = chat.decryptEvents({ events: rawEvents, signingKeys });

// Iterate decrypted messages
for (const dm of result.events) {
  if (dm.event.type === "message") {
    console.log(dm.event.senderId, dm.event.content.text);
  }
}

// Keep the conversation keys for later decryptEvent calls
const cachedKeys = result.conversationKeys;
console.log(cachedKeys.latestVersion); // "3": the newest verified key change, null until one verifies
// For a batch of more than one conversation, read by conversation id instead:
// cachedKeys.latestVersions[conversationId], cachedKeys.keysByConversation[conversationId]
```

**Python example:**
```python
from chat_xdk import DecryptEventsParams

result = chat.decrypt_events(DecryptEventsParams(raw_events, signing_keys=signing_keys))

for dm in result["events"]:
    evt = dm["event"]
    if evt["type"] == "Message":
        print(evt["sender_id"], evt["content"]["text"])

# Cache for later
cached_keys = result["conversation_keys"]
```

**Go example:**
```go
result, err := chat.DecryptEvents(chatxdk.DecryptEventsParams{
    Events:      rawEvents,
    SigningKeys: signingKeys,
})
if err != nil {
    panic(err)
}

for _, dm := range result.Events {
    if dm.Event.Type == "Message" {
        fmt.Println(dm.Event.AsMessage().Text())
    }
}

// Cache for later
cachedKeys := result.ConversationKeys.Keys
```

**JVM example:**
```java
DecryptEventsParams params = new DecryptEventsParams(rawEvents);
params.signingKeys = signingKeys;
DecryptEventsResult result = chat.decryptEvents(params);

for (DecryptedEvent dm : result.events) {
    JsonNode event = dm.event;
    if ("Message".equals(event.path("type").asText())) {
        System.out.println(event.path("content").path("text").asText());
    }
}

// Cache for later
Map<String, byte[]> cachedKeys = result.conversationKeys.keys;
```

**.NET example:**
```csharp
var result = chat.DecryptEvents(new DecryptEventsParams(rawEvents) { SigningKeys = signingKeys });

foreach (var dm in result.Events)
{
    if (dm.Event.GetProperty("type").GetString() == "Message")
        Console.WriteLine(dm.Event.GetProperty("content").GetProperty("text").GetString());
}

// Cache for later
var cachedKeys = result.ConversationKeys.Keys;
```

**Rust example:**
```rust
let result = chat.decrypt_events(&DecryptEventsParams::new(raw_events).with_signing_keys(signing_keys));
for dm in &result.events {
    if let Event::Message(msg) = &dm.event {
        println!("{}", msg.text().unwrap_or(""));
    }
}
let cached_keys = result.conversation_keys.keys;
```

**Ruby example:**
```ruby
result = chat.decrypt_events(ChatXdk::DecryptEventsParams.new(events: raw_events, signing_keys: signing_keys))
result.events.each do |dm|
  puts dm.event["content"]["text"] if dm.event["type"] == "Message"
end
cached_keys = result.conversation_keys.keys
```

**PHP example:**
```php
$result = $chat->decryptEvents(new DecryptEventsParams(events: $rawEvents, signingKeys: $signingKeys));
foreach ($result->events as $dm) {
    if (($dm->event['type'] ?? null) === 'Message') {
        echo $dm->event['content']['text'] ?? '';
    }
}
$cachedKeys = $result->conversationKeys->keys;
```

In Python, `result["errors"]` maps **string** indices (e.g. `"2"`) to error messages — JSON object keys, consistent with other bindings.

---

#### Public keys and the hook

The SDK needs other users' public keys in two places. A decrypt call
verifies each event with its sender's signing key. A prepare call that makes
a conversation key encrypts that key to each member's identity key. Both
come from `GET /2/users/{id}/public_keys`, and one stored set serves both:
the signing keys `set_signing_keys` and `add_signing_keys` fill.

**`add_public_keys(records)`** adds to that set straight from the API's
response. `records` maps a user id to the records in that user's `data`
array, as the API returned them: `public_key_version`, `public_key`,
`signing_public_key` and `identity_public_key_signature`, read under those
names or their camelCase forms, with other fields ignored and the version a
string or a number. A record that lacks its version, identity key or signing
key is left out. Go, .NET, the JVM, Ruby, and PHP have a `PublicKeyRecord` type
that unmarshals from the API's JSON.

**`missing_public_keys(result)`** returns the users whose keys a
`decrypt_events` result lacked: the sender of each entry of its
`missing_signing_keys`, once each, in batch order. Fetch them, add them, and
decrypt the batch again.

**The hook** does those three steps for you. It takes user ids and returns
each user's records, by user id; leave out a user it has nothing for.

| | Set it | Calls that use it |
|---|---|---|
| JS | `createChat({ resolvePublicKeys })` or `chat.setResolvePublicKeys(hook)`; the hook may return a promise | `decryptEventsAsync`, `prepareConversationKeyChangeAsync`, `prepareGroupCreateAsync`, `prepareGroupMembersChangeAsync`, `prepareGroupMembersRemoveAsync`, `recoverSendAsync`, connected-app action `*Async` calls (`prepareMarkConversationReadAsync`, `prepareMessageDeleteAsync`, `prepareConversation*Async`, `prepareMessageTtl*Async`, `prepareScreenCaptureAsync`, `prepareGroup*Async`), and cold-cache send/file/group-metadata `*Async` calls when `resolveConversationKeys` fetches records with missing signer keys |
| .NET | `chat.ResolvePublicKeys = hook`; the hook returns a `Task` | `DecryptEventsAsync`, `PrepareConversationKeyChangeAsync`, `PrepareGroupCreateAsync`, `PrepareGroupMembersChangeAsync`, `PrepareGroupMembersRemoveAsync`, `RecoverSendAsync`, connected-app action `*Async` calls (`PrepareMarkConversationReadAsync`, `PrepareMessageDeleteAsync`, `PrepareConversation*Async`, `PrepareMessageTtl*Async`, `PrepareScreenCaptureAsync`, `PrepareGroup*Async`), and cold-cache send/file/group-metadata `*Async` calls when `ResolveConversationKeys` fetches records with missing signer keys |
| Python | `chat.set_resolve_public_keys(hook)` | `decrypt_events`, the four prepare calls, `add_conversation_keys`, `recover_send`, and cold-cache sends when `set_resolve_conversation_keys` is also set |
| Go | `chat.SetResolvePublicKeys(hook)`; the hook returns `(records, error)` | `DecryptEvents`, the four prepare calls, `AddConversationKeys`, `RecoverSend`, and cold-cache sends when `SetResolveConversationKeys` is also set |
| JVM | `chat.setResolvePublicKeys(resolver)`, a `PublicKeyResolver` | `decryptEvents`, the four prepare calls, `addConversationKeys`, `recoverSend`, and cold-cache sends when `setResolveConversationKeys` is also set |
| Rust | `chat.set_resolve_public_keys(Some(hook))` | `decrypt_events`, the four prepare calls, `add_conversation_keys`, `recover_send`, and cold-cache sends when `set_resolve_conversation_keys` is also set |
| Ruby | `chat.set_resolve_public_keys(resolver)` or block | `decrypt_events`, the four prepare calls, `add_conversation_keys`, `recover_send`, and cold-cache sends when `set_resolve_conversation_keys` is also set |
| PHP | `$chat->setResolvePublicKeys($resolver)` | `decryptEvents`, the four prepare calls, `addConversationKeys`, `recoverSend`, and cold-cache sends when `setResolveConversationKeys` is also set |

In JS and .NET the hook is asynchronous, so only the `Async` methods call
it; the methods without `Async` never do. In the other languages the hook
blocks, and the existing methods call it. The hook runs in your language:
the SDK's Rust core never calls back into it.

With a hook set:

- A decrypt that is passed no signing keys decrypts the batch, calls the
  hook once for `missing_public_keys` of the result, adds what it returns,
  and decrypts the batch once more. A batch that lacks nothing does not call
  it. A decrypt that is passed signing keys verifies with those, as before,
  and does not call it.
- A prepare call that is passed no public keys calls the hook for the
  members it has no stored key for, then encrypts to the stored keys (see
  below).
- The key cache is on: setting a hook calls `set_cache_keys(true)`. Turn it
  off afterwards to keep it off.
- A lookup that did not bring the key it was made for is remembered for a
  minute, per user and key version, and not repeated: the hook is not called
  for a key it could not find with every batch. A key version that was not
  asked for before is asked for at once.
- What the hook throws reaches the caller of the method (a rejected promise,
  an exception, a Go error); a Rust hook returns only records. The lookup is
  remembered either way.

Without a hook, nothing changes: the methods behave as they did.

### Conversation keys (`GET /2/chat/conversations/:id/keys`) and send recovery

Apps that send without pulling full message history — or recover after a key
rotation — can feed `ConversationKeyRecord`s (`key_version`, `conversation_id`,
`encoded_event`) into `add_conversation_keys`, or register a fetch hook via
`set_resolve_conversation_keys` (`ResolveConversationKeys` in .NET,
`createChat({ resolveConversationKeys })` in JS):

- The hook receives `(conversation_id, key_versions)` where `conversation_id`
  is the REST conversation id (`A-B` for 1:1, `g…` for groups) — ready to
  interpolate directly into `GET /2/chat/conversations/:id/keys` with no
  `:` → `-` conversion — and `key_versions` is empty for the latest key or
  lists specific missing key versions. Signing and the key cache stay on the
  canonical colon form (`A:B`). Setting the hook turns the key cache on
  (`set_cache_keys(true)`).
- `add_conversation_keys(records)` returns `()` / `void` / `None` / `nil` /
  `error` and validates every record atomically: every `encoded_event` is
  parsed, checked against any outer `key_version` and `conversation_id`, and
  decrypted with this chat's identity key. Key changes signed at v6+ are
  strictly verified against an identity-bound stored signing key, cached as
  send-eligible, and advance the monotonic per-conversation high-water mark and
  signature-version floor. Historical pre-v6 key changes are accepted for
  decryption only (never for sending or `recover_send`) unless they violate an
  established signature-version floor (for example, a pre-v6 key at a newer
  sequence number than a verified v6+ key) or fail 1:1 signature verification.
  Any tampered, mismatched, unsigned, downgraded, or undecryptable record fails
  the call without caching any key.
- With a conversation-keys hook set, cold-cache sends fetch the latest key
  automatically — via existing send/file/group-metadata methods in blocking
  bindings (Rust, Python, Go, JVM, Ruby, PHP), and via the async wrappers in JS
  and .NET (`encryptMessageAsync`, `encryptForwardAsync`, `encryptReplyAsync`,
  `encryptAddReactionAsync`, `encryptRemoveReactionAsync`, `encryptEditAsync`,
  `encryptFileAsync`, `fileEncryptorAsync`, `prepareGroupTitleChangeAsync`,
  `prepareGroupDescriptionChangeAsync`, `prepareGroupAvatarChangeAsync` /
  PascalCase equivalents in .NET) — and `decrypt_events` (`decryptEventsAsync`
  / `DecryptEventsAsync` in JS and .NET) resolves missing conversation keys
  automatically.
- `recover_send(RecoverSendParams)` (`recoverSendAsync` / `RecoverSendAsync`
  in JS and .NET for hook-backed async recovery) takes a typed `SendProblem`
  and returns `SendRecovery { action: SendRecoveryAction, conversation_key_version, key_change? }`:
  - `SendProblem::ConversationKeyOutOfDate` (`"conversation_key_out_of_date"`,
    JS `"conversationKeyOutOfDate"`): fetches (or uses supplied
    `conversation_keys`), verifies a strictly newer conversation key (rejecting
    stale/downgrade replays), updates the cache, and returns
    `SendRecoveryAction::Reencrypt` (`"reencrypt"`) so the caller can
    re-encrypt and retry the send.
  - `SendProblem::RecipientKeyChanged` (`"recipient_key_changed"`, JS
    `"recipientKeyChanged"`): clears public-key lookup cooldowns, fetches (or
    uses supplied `public_keys`) for all participants (overwriting stored
    `connected_apps` even when `public_key_version` did not change), prepares
    and caches a rotated conversation key change (wrapping every valid
    connected app in `connected_app_conversation_keys`), and returns
    `SendRecoveryAction::RotateKey` (`"rotate_key"`, JS `"rotateKey"`) with
    `key_change` to publish before retrying. In connected-app mode, supports
    non-self 1:1 conversations and groups (when `member_ids` is supplied) and
    rejects self-DMs, groups without `member_ids`, and bare recipient IDs up
    front without fetching keys or mutating cache state. **If your
    `resolve_public_keys` hook sits in front of a TTL cache (such as
    `SharedPublicKeys`), evict the conversation's participants from that cache
    (e.g. `shared.invalidate(participantIds)`) before calling `recover_send`**,
    and cap recovery to one retry per attempt so a persistent error cannot loop.

```typescript
const chat = await createChat({
  resolvePublicKeys: async (userIds) => {
    const out = {};
    for (const id of userIds) out[id] = await api.getPublicKeys(id);
    return out;
  },
  // `conversationId` is already in REST form (`A-B` for 1:1, `g…` for groups).
  resolveConversationKeys: async (conversationId, keyVersions) => {
    const qs = keyVersions.length ? `?key_versions=${keyVersions.join(",")}` : "";
    const resp = await api.get(`/2/chat/conversations/${conversationId}/keys${qs}`);
    return resp.data ?? [];
  },
});

// Cold cache: fetches the conversation's latest key automatically.
const payload = await chat.encryptMessageAsync({ conversationId: "100:200", text: "hello" });

// On a send error (`conversationKeyOutOfDate` or `recipientKeyChanged`):
// For `recipientKeyChanged`, evict participants from any TTL cache first:
//   resolvePublicKeys.invalidate(["100", "200"]);
const recovery = await chat.recoverSendAsync({
  conversationId: "100:200",
  problem: "recipientKeyChanged",
});
if (recovery.action === "rotateKey") {
  // POST recovery.keyChange.requestBody to
  // /2/chat/conversations/${recovery.keyChange.restConversationId}/keys first.
}
const retried = await chat.encryptMessageAsync({ conversationId: "100:200", text: "hello" });
```

```rust
// Rust
let recovery = chat.recover_send(&RecoverSendParams::new("100:200", SendProblem::ConversationKeyOutOfDate))?;
if recovery.action == SendRecoveryAction::RotateKey {
    let kc = recovery.key_change.as_ref().unwrap();
    // POST kc.request_body to /2/chat/conversations/{kc.rest_conversation_id}/keys
}
let retried = chat.encrypt_message(&EncryptMessageParams::new("100:200", "hello"))?;
```

```python
# Python
recovery = chat.recover_send(RecoverSendParams("100:200", SendProblem.CONVERSATION_KEY_OUT_OF_DATE))
if recovery["action"] == SendRecoveryAction.ROTATE_KEY:
    kc = recovery["key_change"]
    # POST kc["request_body"] to /2/chat/conversations/{kc["rest_conversation_id"]}/keys
retried = chat.encrypt_message(EncryptMessageParams("100:200", "hello"))
```

```go
// Go
recovery, err := chat.RecoverSend(chatxdk.RecoverSendParams{
    ConversationID: "100:200",
    Problem:        chatxdk.SendProblemConversationKeyOutOfDate,
})
if recovery.Action == chatxdk.SendRecoveryActionRotateKey {
    // POST recovery.KeyChange.RequestBody to /2/chat/conversations/{recovery.KeyChange.RestConversationID}/keys
}
retried, err := chat.EncryptMessage(chatxdk.EncryptMessageParams{ConversationID: "100:200", Text: "hello"})
```

```csharp
// .NET
var recovery = await chat.RecoverSendAsync(
    new RecoverSendParams("100:200", SendProblem.ConversationKeyOutOfDate));
if (recovery.Action == SendRecoveryAction.RotateKey)
{
    // POST recovery.KeyChange!.RequestBody to /2/chat/conversations/{recovery.KeyChange.RestConversationId}/keys
}
var retried = await chat.EncryptMessageAsync(new EncryptMessageParams("100:200", "hello"));
```

```java
// JVM
SendRecovery recovery = chat.recoverSend(
        new RecoverSendParams("100:200", SendProblem.CONVERSATION_KEY_OUT_OF_DATE));
if (recovery.action == SendRecoveryAction.ROTATE_KEY) {
    // POST recovery.keyChange.requestBody to /2/chat/conversations/{recovery.keyChange.restConversationId}/keys
}
SendPayload retried = chat.encryptMessage(new EncryptMessageParams("100:200", "hello"));
```

```ruby
# Ruby
recovery = chat.recover_send(
  ChatXdk::RecoverSendParams.new(conversation_id: "100:200", problem: ChatXdk::SendProblem::CONVERSATION_KEY_OUT_OF_DATE)
)
if recovery.action == ChatXdk::SendRecoveryAction::ROTATE_KEY
  # POST recovery.key_change.request_body to /2/chat/conversations/{recovery.key_change.rest_conversation_id}/keys
end
retried = chat.encrypt_message(ChatXdk::EncryptMessageParams.new(conversation_id: "100:200", text: "hello"))
```

```php
// PHP
$recovery = $chat->recoverSend(new RecoverSendParams('100:200', SendProblem::ConversationKeyOutOfDate));
if ($recovery->action === SendRecoveryAction::RotateKey) {
    // POST $recovery->keyChange->requestBody to /2/chat/conversations/{$recovery->keyChange->restConversationId}/keys
}
$retried = $chat->encryptMessage(new EncryptMessageParams('100:200', 'hello'));
```

**Public keys for prepare calls.** `prepare_conversation_key_change`,
`prepare_group_create`, `prepare_group_members_change` and
`prepare_group_members_remove` take `public_keys` as optional. Left out or
empty, the keys come from the stored set, for the members the params name:

| Call | Members |
|---|---|
| `prepare_group_create` | `member_ids` and `admin_ids` |
| `prepare_group_members_change` | `current_member_ids` and `new_member_ids` |
| `prepare_group_members_remove` | `remaining_member_ids`, a new optional field: the members who stay, the sender included |
| `prepare_conversation_key_change` | `member_ids`, a new optional field: every participant, the sender included; or, without it, the two users of a one-to-one `conversation_id` |

Only a stored key that passes the identity-binding check (a valid
`identity_public_key_signature`, or an absent/empty one on a user key whose
public keys decode as valid P-256 keys) is encrypted to. A member
with none fails the call with an invalid-input error that names the user
(`public_keys is empty and no public keys are stored for user(s) …`). With
`public_keys` passed, the call uses those keys directly; on a non-self 1:1
`prepare_conversation_key_change`, any passed entry with `connected_apps`
omitted (`None`) is enriched from stored keys and, when a `resolve_public_keys`
hook is set and the user has no stored record yet, fetched through the hook so
neither participant's connected apps are dropped (passing an explicit
`connected_apps` list — including `[]` — or having no hook uses the passed
entries as given). Similarly, on `recover_send(RecipientKeyChanged)` with
partial `public_keys` that omit a participant (such as `sender_id` in direct
mode), the SDK fetches missing participants through `resolve_public_keys` when
set before falling back to the local identity key.

The call encrypts to the newest key version the chat has stored for each
member, and asks the hook only for members it has no key for. A chat that
stored a member's keys before that member registered a new one still
encrypts to the older key. Before a key change that must reach every member's
newest key, add the members' current records with `add_public_keys`, or pass
`public_keys`.

---

#### Many users, many conversations

A server often has many users signed in at once, each in many conversations.

**One chat per signed-in user.** A chat holds one user's private keys and
signs as that user (`set_identity`). Create it when the user signs in, keep
it while the session lasts, and use it for all of that user's conversations.
Never create one per conversation: a chat already keeps each conversation's
state apart, and a second chat for the same user starts with none of it.

| A chat keeps | By |
|---|---|
| Its user's private keys and identity | one user per chat |
| The public keys it has stored | user id and key version |
| The key cache: every conversation key it has verified or made | conversation and key version |
| The newest verified key version | conversation |
| The public-key lookups it does not repeat for a minute | user id and key version |

**One hook function for every chat.** Other users' public keys are the same
whichever chat asks, but each chat stores only the keys it was given. Give
every chat the same hook function, over one cache of
`GET /2/users/{id}/public_keys` answers for the whole process, so two chats
that meet the same user cost one request. Have the cache:

- share a lookup that is under way, so calls that ask for one user at the
  same time make one request;
- drop a lookup that failed, so the next call tries again;
- expire each answer after a few minutes, so a key a user registers later
  is picked up.

```js
import { createChat } from "@xdevplatform/chat-xdk-server";

const KEY_TTL_MS = 5 * 60_000;
const keyCache = new Map(); // userId -> { records: Promise<records | null>, expires }
const resolvePublicKeys = async (ids) => {
  const out = {};
  await Promise.all(ids.map(async (id) => {
    let entry = keyCache.get(id);
    if (!entry || entry.expires <= Date.now()) {
      const fresh = { expires: Date.now() + KEY_TTL_MS };
      // A failed lookup is dropped, so the next call fetches again.
      fresh.records = xApi.getPublicKeys(id).catch(() => {
        if (keyCache.get(id) === fresh) keyCache.delete(id);
        return null;
      });
      keyCache.set(id, (entry = fresh));
    }
    const recs = await entry.records;
    if (recs) out[id] = recs;
  }));
  return out;
};

const chats = new Map(); // localUserId -> Promise<chat>
function chatFor(user) {
  if (!chats.has(user.id)) chats.set(user.id, openChat(user));
  return chats.get(user.id);
}
async function openChat(user) {
  const chat = await createChat({ resolvePublicKeys });
  chat.importKeys({ keys: user.privateKeys, signingKeyVersion: user.signingKeyVersion });
  chat.setIdentity({ userId: user.id, signingKeyVersion: user.signingKeyVersion });
  return chat;
}

// For a request of a signed-in user:
const chat = await chatFor(user);
const result = await chat.decryptEventsAsync({ events });
```

`xApi.getPublicKeys(id)` stands for your call to
`GET /2/users/{id}/public_keys`, which resolves to the `data` array of the
response. `chats` keeps the promise of each chat, so two requests of one
user that arrive together share one chat. A chat from
`@xdevplatform/chat-xdk` unlocks from Juicebox in `openChat` instead
(`createChat({ juiceboxConfig, getAuthToken, resolvePublicKeys })`, then
`unlock(pin)`); run those Juicebox calls one chat at a time. In JavaScript
before 0.7.6, wait for a process's first `createChat` call to return before
you make the next: chats created at the same time on first use shared one
chat's keys and identity.

Each example has the same two pieces as code that runs, with tests:

| Language | Shared hook | One chat per user | File |
|---|---|---|---|
| JavaScript | `sharedPublicKeys(getPublicKeys, { ttlMs })` | `UserChats` | [`examples/js/src/multi-user.mjs`](../examples/js/src/multi-user.mjs) |
| Python | `SharedPublicKeys(fetch, ttl_seconds).resolve` | `UserChats` | [`examples/python/multi_user.py`](../examples/python/multi_user.py) |
| Go | `NewSharedPublicKeys(fetch, ttl).Resolve` | `UserChats` | [`examples/go/multiuser.go`](../examples/go/multiuser.go) |
| Rust | `SharedPublicKeys::new(fetch)`, and its `hook()` | `UserChats` | [`examples/rust/src/multi_user.rs`](../examples/rust/src/multi_user.rs) |
| .NET | `new SharedPublicKeys(fetch, ttl).ResolveAsync` | `UserChats` | [`examples/dotnet/ChatBot/MultiUser.cs`](../examples/dotnet/ChatBot/MultiUser.cs) |
| JVM | `new SharedPublicKeys(fetcher)`, a `PublicKeyResolver` | `UserChats` | [`examples/jvm/.../SharedPublicKeys.java`](../examples/jvm/src/main/java/com/example/chatbot/SharedPublicKeys.java) |
| Ruby | `SharedPublicKeys.new(fetcher, ttl_seconds:).method(:resolve)` | `UserChats` | [`examples/ruby/lib/multi_user.rb`](../examples/ruby/lib/multi_user.rb) |
| PHP | `(new SharedPublicKeys($fetcher, $ttlSeconds))->resolve(...)` | `UserChats` | [`examples/php/src/MultiUser.php`](../examples/php/src/MultiUser.php) |

In Python, Go, Rust, Ruby, PHP, and on the JVM the hook blocks and runs on the thread of
the call that needs the keys, so a cache shared by chats on several threads
must be safe to call from all of them.

**When a new key is picked up.** A chat asks the hook only for keys it
lacks. A decrypt asks for a signing key at a version the chat has not
stored, so a key a user registers later is asked for as soon as an event
names it. While the cached answer is older than that key, the event stays in
`errors` and the chat asks again after its minute: the key arrives within
the cache's expiry time plus that minute, and the event decrypts when you
pass it again. A prepare call asks only for members the chat has no key for
(see above), so refresh the members' keys before a key change:
`chat.addPublicKeys(await resolvePublicKeys(memberIds))` makes no request
while the answers are cached.

**Add keys, don't replace them.** `set_signing_keys` replaces every stored
key, the ones the hook fetched included, and the chat then waits out the
minute before it asks the hook for them again. With a hook set, give a chat
keys you already hold with `add_signing_keys` or `add_public_keys`.

**Signing out.** Take the user's chat out of your map and release it:
`free()` in JS, `Close()` in Go, `close()` on the JVM and in PHP, `close` in
Ruby, `Dispose()` in .NET; in Python and Rust, call `lock()` and drop the
chat. Its private keys and cached conversation keys are then cleared from
memory.

The feature-switch requests need no such setup: chats that read the same
URL already share one request.

---

#### decrypt_event — single event, with pre-cached keys

Decrypts a single event using conversation keys you already have — cached from a prior `decryptEvents` or `extractConversationKeys` call, or resolved from the opt-in key cache (`setCacheKeys`) when the key map is empty.

A key change that verifies is recorded as `decryptEvents` records it: its version becomes the conversation's newest verified one unless a newer is known, and with the key cache on its key is cached. So a chat that receives its events one at a time needs no batch call to pick up a rotated key.

**Params: `DecryptEventParams`**

| Field | JS | Python | Rust | Go | JVM | .NET | Ruby | PHP | Description |
|---|---|---|---|---|---|---|---|---|---|
| event_b64 | `eventB64: string` | `event_b64: str` | `event_b64: String` | `EventB64 string` | `String eventB64` | `string EventB64` | `event_b64: String` | `string $eventB64` | One base64-encoded raw event. |
| conversation_keys | `conversationKeys?: ConversationKeyMap \| null` | `conversation_keys: dict[str, bytes] \| None = None` | `conversation_keys: HashMap<String, XChatConversationKey>` | `ConversationKeys map[string][]byte` | `Map<String, byte[]> conversationKeys` (or the one-argument constructor) | `IReadOnlyDictionary<string, byte[]>? ConversationKeys` (optional constructor argument) | `conversation_keys: Hash{String => String} \| nil` | `?array $conversationKeys = null` | Pre-extracted keys: **version → raw 32-byte key**, the event's conversation's entry in `keys_by_conversation` of a batch result (or its `keys`, when the batch was one conversation's). Every binding passes raw key bytes. Optional everywhere but Rust, where the map may be empty: omitted or empty, the keys come from the opt-in key cache (`setCacheKeys`), and non-message events (typing, read receipts) need no keys at all. |
| signing_keys | `signingKeys?: SigningKeyEntry[] \| null` | `signing_keys: list[dict] \| None` (keyword) | `signing_keys: Option<Vec<SigningKeyEntry>>` | `SigningKeys []SigningKeyEntry` (nil = unset) | `List<SigningKeyEntry> signingKeys` (null = unset) | `IReadOnlyList<SigningKeyEntry>? SigningKeys` | `signing_keys: Array<SigningKeyEntry> \| nil` | `?array $signingKeys = null` | Signing keys for **the event's sender**. The SDK matches by `publicKeyVersion` against the version in the event's signature. Leaving it unset (or empty) falls back to the stored signing keys (`setSigningKeys`, `addSigningKeys`, `addPublicKeys`); if none are stored either, under the default reject-unverified policy every **signed** event fails with an error. This call never calls a public-keys hook. Only after `setRejectUnverified(false)` are such events returned with `verified: false`. |

**Returns: `Event`** directly — or **throws/raises** on failure (unlike `decryptEvents` which collects errors). It also throws an invalid-input error for an event decrypt drops: a member removal's title or description re-encryption, marked `for_key_rotation` (see [decrypt_events](#decrypt_events--batch-self-contained)). A loop over single events catches the error and moves on to the next event, as it does for an unverified one.

```typescript
// JS — returns Event, throws on error
interface DecryptEventParams {
  eventB64: string;
  conversationKeys?: ConversationKeyMap | null;  // omitted ⇒ opt-in key cache (setCacheKeys)
  signingKeys?: SigningKeyEntry[] | null;  // unset ⇒ keys from setSigningKeys; if
                                           // none stored, signed events throw,
                                           // unless setRejectUnverified(false)
}
decryptEvent(params: DecryptEventParams): Event
```

```python
# Python — returns dict, raises on error
DecryptEventParams(
    event_b64: str,
    conversation_keys: dict[str, bytes] | None = None,  # { version: bytes };
                                          # None ⇒ opt-in key cache (set_cache_keys)
    *,
    signing_keys: list[dict] | None = None,  # None ⇒ keys from set_signing_keys;
                                             # if none stored, signed events raise,
                                             # unless set_reject_unverified(False)
)
decrypt_event(params: DecryptEventParams) -> dict
```

**JS example:**
```typescript
// You cached keys from a previous decryptEvents call
const cachedKeys = previousResult.conversationKeys.keys;

// A new event arrives via webhook (payload `p`)
const event = chat.decryptEvent({
  eventB64: p.encoded_event,
  conversationKeys: cachedKeys,
  signingKeys: [
    { userId: "111", publicKeyVersion: "2", publicKey: "BASE64...", identityPublicKey: "BASE64...", identityPublicKeySignature: "BASE64..." },
  ],
});

if (p.is_message_request) {
  // Handle message request (comes from the webhook payload, not `event`)
}

console.log(event.type);             // "message"
console.log(event.senderId);         // "111"
console.log(event.content.text);     // "hello"
console.log(event.verified);         // true
```

**Python example:**
```python
from chat_xdk import DecryptEventParams

event = chat.decrypt_event(
    DecryptEventParams(payload["encoded_event"], cached_keys, signing_keys=sender_signing_keys)
)
if payload.get("is_message_request"):
    pass  # Handle message request (comes from the webhook payload, not `event`)
if event["type"] == "Message":
    print(event["content"]["text"])
```

**Go example:**
```go
event, err := chat.DecryptEvent(chatxdk.DecryptEventParams{
    EventB64:         webhookPayload.EncodedEvent,
    ConversationKeys: cachedKeys,
    SigningKeys:      senderSigningKeys,
})
if err != nil {
    panic(err)
}
if webhookPayload.IsMessageRequest {
    // Handle message request (comes from the webhook payload, not `event`)
}
fmt.Println(event.Type)
```

**JVM example:**
```java
DecryptEventParams params = new DecryptEventParams(webhookPayload.path("encoded_event").asText(), cachedKeys);
params.signingKeys = senderSigningKeys;
JsonNode event = chat.decryptEvent(params);
if (webhookPayload.path("is_message_request").asBoolean(false)) {
    // Handle message request (comes from the webhook payload, not `event`)
}
if ("Message".equals(event.path("type").asText())) {
    System.out.println(event.path("content").path("text").asText());
}
```

**.NET example:**
```csharp
var eventJson = chat.DecryptEvent(
    new DecryptEventParams(eventB64, cachedKeys) { SigningKeys = senderSigningKeys });
if (webhookPayload.TryGetProperty("is_message_request", out var req) && req.GetBoolean())
{
    // Handle message request (comes from the webhook payload, not `eventJson`)
}
if (eventJson.GetProperty("type").GetString() == "Message")
    Console.WriteLine(eventJson.GetProperty("content").GetProperty("text").GetString());
```

**Rust example:**
```rust
let event = chat.decrypt_event(
    &DecryptEventParams::new(event_b64, cached_keys).with_signing_keys(sender_signing_keys),
)?;
if is_message_request {
    // Handle message request (comes from the webhook payload, not `event`)
}
if let Event::Message(msg) = event {
    println!("{}", msg.text().unwrap_or(""));
}
```

**Ruby example:**
```ruby
event = chat.decrypt_event(
  ChatXdk::DecryptEventParams.new(event_b64: payload["encoded_event"], conversation_keys: cached_keys, signing_keys: sender_signing_keys)
)
if payload["is_message_request"]
  # Handle message request (comes from the webhook payload, not `event`)
end
puts event["content"]["text"] if event["type"] == "Message"
```

**PHP example:**
```php
$event = $chat->decryptEvent(new DecryptEventParams(
    eventB64: $payload['encoded_event'],
    conversationKeys: $cachedKeys,
    signingKeys: $senderSigningKeys,
));
if (!empty($payload['is_message_request'])) {
    // Handle message request (comes from the webhook payload, not `$event`)
}
if (($event['type'] ?? null) === 'Message') {
    echo $event['content']['text'] ?? '';
}
```

> **Message requests:** Plain-text 1:1 sends to a non-follower come back from
> `POST /2/chat/conversations/{id}/messages` with `is_message_request: true`,
> and incoming webhook payloads carry `is_message_request` outside the Thrift
> event. The SDK's decrypted `Event` does **not** expose `is_message_request` —
> inspect it on the X API response or webhook payload directly.

---

#### Side-by-side comparison

| | `decryptEvent` | `decryptEvents` |
|---|---|---|
| **Input** | 1 event (`string`) | N events (`string[]`) |
| **Conversation keys** | Caller provides (`ConversationKeyMap`); empty ⇒ opt-in key cache (`setCacheKeys`) | SDK extracts from KeyChange events internally |
| **Signing keys** | For the **sender only**, matched by `publicKeyVersion`; unset ⇒ `setSigningKeys` store | For **all participants**, SDK filters by `userId` per event; unset ⇒ `setSigningKeys` store |
| **Error handling** | **Throws** on failure | Per-event errors collected in `result.errors`; throws only for invalid params |
| **A removal's title and description re-encryptions** | Throws an invalid-input error | Left out of `events`, recorded in `errors` |
| **Return type** | `Event` (flat) | `DecryptEventsResult` wrapping `DecryptedEvent[]` |
| **Returns original b64** | No | Yes (`originalB64` on each message) |
| **A key change that does not verify** | Throws, unless `setRejectUnverified(false)`; the error says whether the event is unsigned, its sender's signing key is missing or was rejected, or its signature is invalid | Recorded in `errors`, unless `setRejectUnverified(false)`; under either setting, reported in `unverifiedKeyChanges` with why and whether its key was dropped |
| **Returns conv keys** | No | Yes (`conversationKeys`: `keys` and `latestVersion`, and per conversation `keysByConversation` and `latestVersions`) |
| **Parses each event** | 1× | multiple passes (key extraction → key-change signature enforcement → freshness pinning → senderId extraction → decrypt) |
| **Requires KeyChange in input** | No — you bring your own keys | Yes — or keyless messages end up in `errors` |

---

#### Shared types

**ConnectedApp** — one entry of a user's `connected_apps` array returned by
`GET /2/users/{id}/public_keys`. Pass the X API response to the SDK as usual
(`resolvePublicKeys`, `addPublicKeys`, `SigningKeyEntry`, or `PublicKeyInput`;
JS accepts `ConnectedAppSnake | ConnectedAppCamel`). The SDK preserves each
user's connected apps and verifies their keys and signatures for you.

When you prepare a **non-self 1:1** key change
(`prepare_conversation_key_change`), the SDK includes any eligible connected
apps in `PreparedConversationChange.request_body` (and also exposes them on
`connected_app_conversation_keys`). Any broken or invalid connected-app entry
is skipped consistently on every path (passed-in, stored, or fetched via a
hook) and reported in `skipped_connected_apps` (`{ clientAppId, reason }`)
rather than failing the 1:1 key change. Group conversations
(`prepare_group_create`, `prepare_group_members_change`,
`prepare_group_members_remove`, and group `prepare_conversation_key_change`)
and self-DMs (`user:user`) never include connected apps. When a
`PublicKeyInput` omits `connected_apps` (`None` / `null` / `undefined`), the
SDK uses any connected apps already stored for that user; passing an explicit
empty list (`[]`) opts out. On decrypt, key changes, messages, and signed 1:1
actions sent by a connected app are verified automatically. See [Connected apps](#connected-apps)
for an end-to-end walkthrough, and [`docs/CRYPTO.md`](CRYPTO.md) for wire
details:
```typescript
// JS — one interface per casing so raw API responses pass straight in
type ConnectedApp = ConnectedAppSnake | ConnectedAppCamel;

interface SkippedConnectedApp {
  clientAppId: string;
  reason: string;
}
```

**SigningKeyEntry** — used by both methods. Every field maps directly to one
entry of the X API public keys response, so you can pass the API data through
unchanged:
```typescript
// JS
interface SigningKeyEntry {
  userId: string;                     // user ID that owns this key
  publicKeyVersion: string;           // key version from the X API ("public_key_version")
  publicKey: string;                  // base64 signing public key ("signing_public_key")
  identityPublicKey: string;          // base64 identity public key ("public_key")
  identityPublicKeySignature: string; // base64 raw r||s binding signature ("identity_public_key_signature")
  connectedApps?: ConnectedApp[] | null;         // optional; API spelling `connected_apps` also accepted
  connectedAppsVersion?: string | null;          // optional; API spelling `connected_apps_version` also accepted
  connectedAppsBindingSignature?: string | null; // optional; API spelling `connected_apps_binding_signature` also accepted
}
```
```python
# Python
{
  "user_id": "123",
  "public_key_version": "1",
  "public_key": "BASE64...",                    # signing public key
  "identity_public_key": "BASE64...",
  "identity_public_key_signature": "BASE64...",
  # optional: "connected_apps": [...], "connected_apps_version": "...",
  #           "connected_apps_binding_signature": "..."
}
```

The SDK checks each entry's identity binding (`identityPublicKeySignature`)
before trusting it for signature verification: any present signature must verify
over `identityPublicKey`, while an absent or empty `identityPublicKeySignature`
is accepted on user keys when both public keys decode as valid P-256 keys
(connected-app keys always require a valid signature). In Rust,
`SigningKeyEntry::new` takes the five fields in the order above (pass `""` when
omitted), with `.with_connected_apps(...)` for connected apps.

**PublicKeyRecord** — one element of the `data` array that
`GET /2/users/{id}/public_keys` returns. `add_public_keys` takes each user's
records by user id, and a public-keys hook returns them the same way, so the
API's response passes through unchanged. The SDK reads the key fields and
optional `connected_apps` metadata under the API's snake_case names or their
camelCase forms, takes versions/ids as strings or numbers, and ignores every
other field:
```typescript
// JS — one interface per casing so raw API responses pass straight in
type PublicKeyRecord = PublicKeyRecordSnake | PublicKeyRecordCamel;
type PublicKeyRecords = { [userId: string]: PublicKeyRecord[] };
type ResolvePublicKeys = (userIds: string[]) => PublicKeyRecords | Promise<PublicKeyRecords>;
```
```python
# Python: records by user id
{"123": [{"public_key_version": "1", "public_key": "BASE64...",
          "signing_public_key": "BASE64...", "identity_public_key_signature": "BASE64...",
          "connected_apps": [...]}]}
```
Rust, Go, .NET, JVM, Ruby, and PHP have a `PublicKeyRecord` type with these fields
(`PublicKeyRecord::new` in Rust takes the four core fields in the order above,
with `.with_connected_apps(...)`); in Go, .NET, JVM, Ruby, and PHP it unmarshals
from the API's JSON. One record becomes one stored entry (with its `connected_apps` preserved): the
SDK verifies each user's and connected app's keys for you.

**MissingSigningKey** — an entry of a batch result's `missing_signing_keys`:
the `user_id` of an event's sender and the `public_key_version` its
signature names (`userId` and `publicKeyVersion` in JS).

**ConversationKeyMap** — the `conversationKeys` field of `DecryptEventParams` and of the file decrypt params, the `keys` field of `ConversationKeyResult`, and each conversation's entry in its `keysByConversation`:
```typescript
// JS
type ConversationKeyMap = { [version: string]: Uint8Array };
```
```python
# Python
{ "1": b"\x01\x02...", "2": b"\x03\x04..." }
```

#### Verification policy

`setRejectUnverified(true)` (the default) rejects every signed event whose signature cannot be verified — including encrypted messages, key changes, read receipts, marked-unread markers, deletes, group changes, and settings changes.

| Event | Default (`setRejectUnverified(true)`) | Permissive (`setRejectUnverified(false)`) |
|---|---|---|
| Encrypted message (`conversationKeyVersion` set) | Verified → `verified: true`; missing/unverifiable/invalid signature → **rejected** | Always returned (`verified: true` only when signature verifies) |
| KeyChange, ReadReceipt, MarkedUnread, MessageDeleted, ConversationDeleted, GroupChange, SettingsChange | Verified → `verified: true`; missing/unverifiable/invalid signature → **rejected** | Always returned (`verified: true` only when signature verifies) |
| Unencrypted message (`conversationKeyVersion` absent) — unencrypted conversation or before encryption started | Returned with `conversationKeyVersion: null`, `verified: false` | Returned with `conversationKeyVersion: null`, `verified: false` |
| Unencrypted message (`conversationKeyVersion` absent) — at or after encryption started | **Rejected** (`verification` error, downgrade protection) | Returned with `conversationKeyVersion: null`, `verified: false` |
| Typing, Failure, MemberDeleted | Always returned (unsigned by protocol) | Always returned |

"Rejected" means `decryptEvent` throws/returns a `verification` error and `decryptEvents` records the event in `errors`.

**Unencrypted messages and mixed history**: An unencrypted message (no `conversationKeyVersion`) is readable by default with `conversationKeyVersion: null` and `verified: false` when the conversation is not known to be encrypted, or when the message predates when the conversation became encrypted (so older unencrypted history in a conversation that later became encrypted stays readable, including when mixed into the same `decryptEvents` batch in any order). Messages sent unencrypted after a conversation became encrypted are rejected by default; call `setRejectUnverified(false)` to read them, which turns off signature verification for all events. Unencrypted messages carry no sender authentication; check `verified` (and `conversationKeyVersion`) before treating a message as authenticated. See [CRYPTO.md — Unencrypted Messages & Downgrade Protection](CRYPTO.md#unencrypted-messages--downgrade-protection) for the ordering rules.

### Message Encryption

| # | Method | Rust | JS | Python | Go | JVM | .NET | Ruby | PHP |
|---|--------|------|-----|--------|-----|------|------|------|-----|
| 26 | **encrypt_message** | `encrypt_message(&EncryptMessageParams) → SendPayload` | `encryptMessage(params)` / `encryptMessageAsync(params)` → `SendPayload` | `encrypt_message(EncryptMessageParams) → SendPayload` | `EncryptMessage(params EncryptMessageParams) (*SendPayload, error)` | `encryptMessage(EncryptMessageParams)` | `EncryptMessage(EncryptMessageParams)` / `EncryptMessageAsync(…)` | `encrypt_message(EncryptMessageParams)` → `SendPayload` | `encryptMessage(EncryptMessageParams)` → `SendPayload` |
| 67 | **encrypt_forward** | `encrypt_forward(&EncryptForwardParams) → SendPayload` | `encryptForward(params)` / `encryptForwardAsync(params)` → `SendPayload` | `encrypt_forward(EncryptForwardParams) → SendPayload` | `EncryptForward(params EncryptForwardParams) (*SendPayload, error)` | `encryptForward(EncryptForwardParams)` | `EncryptForward(EncryptForwardParams)` / `EncryptForwardAsync(…)` | `encrypt_forward(EncryptForwardParams)` → `SendPayload` | `encryptForward(EncryptForwardParams)` → `SendPayload` |
| 27 | **encrypt_reply** | `encrypt_reply(&EncryptReplyParams) → SendPayload` | `encryptReply(params)` / `encryptReplyAsync(params)` → `SendPayload` | `encrypt_reply(EncryptReplyParams) → SendPayload` | `EncryptReply(params EncryptReplyParams) (*SendPayload, error)` | `encryptReply(EncryptReplyParams)` | `EncryptReply(EncryptReplyParams)` / `EncryptReplyAsync(…)` | `encrypt_reply(EncryptReplyParams)` → `SendPayload` | `encryptReply(EncryptReplyParams)` → `SendPayload` |
| 28 | **encrypt_add_reaction** | `encrypt_add_reaction(&EncryptReactionParams) → SendPayload` | `encryptAddReaction(params)` / `encryptAddReactionAsync(params)` → `SendPayload` | `encrypt_add_reaction(EncryptReactionParams) → SendPayload` | `EncryptAddReaction(params EncryptReactionParams) (*SendPayload, error)` | `encryptAddReaction(EncryptReactionParams)` | `EncryptAddReaction(EncryptReactionParams)` / `EncryptAddReactionAsync(…)` | `encrypt_add_reaction(EncryptReactionParams)` → `SendPayload` | `encryptAddReaction(EncryptReactionParams)` → `SendPayload` |
| 29 | **encrypt_remove_reaction** | `encrypt_remove_reaction(&EncryptReactionParams) → SendPayload` | `encryptRemoveReaction(params)` / `encryptRemoveReactionAsync(params)` → `SendPayload` | `encrypt_remove_reaction(EncryptReactionParams) → SendPayload` | `EncryptRemoveReaction(params EncryptReactionParams) (*SendPayload, error)` | `encryptRemoveReaction(EncryptReactionParams)` | `EncryptRemoveReaction(EncryptReactionParams)` / `EncryptRemoveReactionAsync(…)` | `encrypt_remove_reaction(EncryptReactionParams)` → `SendPayload` | `encryptRemoveReaction(EncryptReactionParams)` → `SendPayload` |
| 30 | **encrypt_edit** | `encrypt_edit(&EncryptEditParams) → SendPayload` | `encryptEdit(params)` / `encryptEditAsync(params)` → `SendPayload` | `encrypt_edit(EncryptEditParams) → SendPayload` | `EncryptEdit(params EncryptEditParams) (*SendPayload, error)` | `encryptEdit(EncryptEditParams)` | `EncryptEdit(EncryptEditParams)` / `EncryptEditAsync(…)` | `encrypt_edit(EncryptEditParams)` → `SendPayload` | `encryptEdit(EncryptEditParams)` → `SendPayload` |
| 31 | **prepare_message_delete** | `prepare_message_delete(&MessageDeleteParams) → PreparedAction` | `prepareMessageDelete(params)` / `prepareMessageDeleteAsync(params)` → `PreparedAction` | `prepare_message_delete(MessageDeleteParams) → dict` | `PrepareMessageDelete(params MessageDeleteParams) (*PreparedAction, error)` | `prepareMessageDelete(MessageDeleteParams)` → `PreparedAction` | `PrepareMessageDelete(MessageDeleteParams)` / `PrepareMessageDeleteAsync(…)` → `PreparedAction` | `prepare_message_delete(MessageDeleteParams)` → `PreparedAction` | `prepareMessageDelete(MessageDeleteParams)` → `PreparedAction` |
| 32 | **prepare_mark_conversation_read** | `prepare_mark_conversation_read(&MarkConversationReadParams) → PreparedAction` | `prepareMarkConversationRead(params)` / `prepareMarkConversationReadAsync(params)` → `PreparedAction` | `prepare_mark_conversation_read(MarkConversationReadParams) → dict` | `PrepareMarkConversationRead(params MarkConversationReadParams) (*PreparedAction, error)` | `prepareMarkConversationRead(MarkConversationReadParams)` → `PreparedAction` | `PrepareMarkConversationRead(MarkConversationReadParams)` / `PrepareMarkConversationReadAsync(…)` → `PreparedAction` | `prepare_mark_conversation_read(MarkConversationReadParams)` → `PreparedAction` | `prepareMarkConversationRead(MarkConversationReadParams)` → `PreparedAction` |

Required fields of `EncryptMessageParams` (all bindings, names per language
idiom): `conversation_id` and `text`. Everything else is an optional override:

- `sender_id` / `signing_key_version` — resolve from the session identity
  (`set_identity`) when omitted, or inferred automatically in connected-app
  mode on non-self 1:1s (pass `sender_id` in connected-app mode when both
  participants of a 1:1 authorize the same app, and on all group `g…` sends).
  On both paths, `sender_id` must be one of the two participants of any 1:1
  conversation ID.
- `conversation_key` / `conversation_key_version` — resolve from the opt-in
  key cache (`set_cache_keys`) when omitted. The pair travels together: set
  both or neither.
- `entities`, `attachments`, `quick_reply`, `ctas`, `should_notify` (defaults to true), `ttl_msec`.

An omitted value and its explicit equivalent produce byte-identical signed
output for the same logical inputs (Rust: `params.with_identity(…)` /
`params.with_conversation_key(…)`).
The SDK generates the message id and returns it on the `SendPayload` (see
below), together with `event_b64`: the message as recipients receive it.

**A message with files is built before its files are encrypted.** Each file —
a media attachment, or a link card's banner or favicon image — names the
`media_hash_key` its upload started with. Encrypt the message first, then
encrypt each file from the payload's `event_b64` and its `media_hash_key`
(see [Files (Media)](#files-media)). In v1 (see below) the SDK derives the id
of a message with files from the conversation key and its version, the
sender, the conversation, and the files' media hash keys in order, so
building the same message again (same files, sender, conversation and key)
gives the same id, and the files encrypted for it stay valid. The text does
not affect the id. v0 messages, and messages without files, take a random
id, as in 0.5.x. Each file needs its own media hash key: an empty one, or one
listed in more than one attachment, is rejected.

**Upload each file for one message only.** Because the text does not affect
a v1 message's id, a second message in the same conversation, from the same
sender under the same key version, that reuses the first one's uploads gets
the first one's id, and recipients, who deduplicate on the message id, drop
it as a repeat. To send the same file again, upload it again: the new upload
gets its own media hash key.

**The SDK picks each send's format.** An encrypted send (message, reply,
reaction, edit) is either v0, the 0.5.x format, with contents under the
conversation key, no `contents_encryption_version`, and signature version 7,
or v1, with contents encrypted under a key derived from the conversation key,
the sender id, and the message id, the `MessageCreateEvent` marked with
`contents_encryption_version` 1, and signature version 10, which covers that
field (see [CRYPTO.md — Message Keys](CRYPTO.md#message-keys)). Files follow
their message's format. The sender id must be the sender's numeric user id
and the conversation key version an integer, as the key-change event carries
it; anything else is rejected, since v1 recipients derive the key from the
numeric id and look the key up by the version. As in X clients' v1 sends, a
v1 send's encoded signature lists the signing keys the message relies on, by
user id and key version (its sender's and, for a reply, those of the quoted
message's sender and of its edit's), a v1 reaction sets `should_notify` only
in a one-to-one conversation, and a v1 reaction removal or edit sets it to
false.

**Every user id is a string of digits** in every binding: the `set_identity`
user id, `sender_id`, `reply_to_sender_id`, the `user_id` of each public key,
and group member, admin and pending-member ids. Each must be a positive
integer written without a sign or leading zeros, and anything else fails
with an error naming the field (`Invalid reply_to_sender_id '…'`). JS takes
no numbers for them: ids pass 2^53, where JS numbers stop being exact.

**Every key version is a string of digits**, as the X API returns it: the
signing-key version (`signing_key_version` in `set_identity`,
`import_keys` and per call, and each public key's `public_key_version`) and the
`conversation_key_version`. Both kinds take the same check, a non-negative
integer written without a sign or leading zeros, and anything else fails
with an error naming the field.

Sends default to v1 (per-message keys), and honor the X API's `v1_send`
feature switch when it explicitly returns `false` (rolling back to v0). The
JS, Python, Go, .NET, JVM, Ruby, and PHP bindings read the switch in the
background when a chat is created, again once `set_identity` gives it a
sender, and again every 5 minutes, retrying a read that fails (see
[ARCHITECTURE.md — Feature Switches](ARCHITECTURE.md#feature-switches)).
Until an answer explicitly sets `v1_send` to `false`, sends use v1. Files
encrypted from a v0 build of a message don't open with a v1 build of it, so
encrypt each file from the payload you send. **The Rust crate and the C ABI
never fetch it:** a Rust app or a C caller makes the request and hands a chat
the answer with `set_feature_switches` or `chat_xdk_set_feature_switches`
(see [Constructor & Config](#constructor--config)); without one, sends use v1
by default. The fetch logs nothing; to see which format a send used, read the
payload's `signature_info.signature_version`: `"7"` for v0, `"10"` for v1. A
0.5.x reader rejects a v1 send as a signature verification failure, so in its
logs v1 sends look like forged messages.

The `entities` parameter shape is split by binding: **Rust, .NET, JVM, Ruby, and PHP**
take structured `EntityDescriptor` objects (`{ start, end, entity_type }`),
while **JS, Python, and Go** take positional `[start, end, type]` tuples
(`EntityTuple` in JS/Go, plain tuples in Python). Offsets are half-open
`[start, end)` UTF-16 code units — see the
[EntityDescriptor / EntityTuple](#entitydescriptor-rust-net-jvm-ruby--entitytuple-go-js--tuple-python)
type section.
The `attachments` parameter takes media, URL-card (optionally with encrypted
banner/favicon preview images), and post descriptors — see
[AttachmentDescriptor (send side)](#attachmentdescriptor-send-side).
The `quick_reply` parameter attaches a quick-reply request (selectable
options) or response (the selected option) — see
[QuickReply](#quickreply).
The `ctas` parameter attaches call-to-action buttons (label plus URL) — see
[CallToAction](#calltoaction).
**Temporary restriction:** `encrypt_message` and `encrypt_reply` reject
attachment lists that current first-party clients cannot render — multiple
attachments are allowed only when every one is image/gif/video media
(`media_type` 1/2/3, or omitted, which defaults to image), up to 10 per
message; everything else — audio, file, svg, or unrecognized media types, URL
cards, and posts — must be the sole attachment. Disallowed combinations fail
with a "disallowed attachment combination…" (or "too many attachments…")
error in every binding rather than producing a message that
breaks receivers. This mirrors the first-party encrypted-send rules and will
be relaxed when clients support heterogeneous attachment lists; the wire
format already carries them.

**Forwards.** `encrypt_forward` sends an existing message on as a new
message, the way the X apps' forward sheet does. Its `EncryptForwardParams`
takes `conversation_id` (where the forward goes) and `forwarded_text`, the
full text of the message being forwarded (empty when it has none), plus
optional `forwarded_entities` (offsets into `forwarded_text`), `text` (a
comment) with `entities` (offsets into `text`), `attachments` (the
original's attachments, each file uploaded again to this conversation and
encrypted afterwards as for `encrypt_message`), and the identity, key,
`should_notify` and `ttl_msec` fields of `EncryptMessageParams`. The
original travels in the message's `forwarded_message`, the comment as its
`text`, and `sent_from` is `MESSAGE_FORWARD_SHEET`, so the decrypted
message reads back with those fields. A forward with an empty
`forwarded_text` and no attachments, or with `entities` but no `text`, fails
with `InvalidInput`.

**Replies are event-based.** The simplest form of `EncryptReplyParams` passes
`reply_to_events` (`replyToEvents` in JS, on the JVM, and in PHP;
`ReplyToEvents` in Go and .NET) — every raw base64 event held for the target
message, in any order (the original, any edits, and any key-change events;
extra events are ignored). The SDK identifies the original message, selects
the latest edit of that target by the original's sender (highest
`sequence_id`), uses any key-change events as fallback keys after the cache,
derives the reply preview (sequence id, message id, sender, text, entities,
attachments), and embeds the raw events so recipients can validate the preview
(see [CRYPTO.md — Reply preview validation](CRYPTO.md#reply-preview-validation)).
If several messages are present and `reply_to_event` is unset, the SDK picks
the one the edits target or returns an invalid-input error when ambiguous.

The individual event fields — `reply_to_event` (the raw original),
`reply_to_edit_event` (the raw edit when edited), and `reply_to_ckces` (raw
key-change events for an older key version; never embedded, since recipients
open the original with their own keys) — remain supported and override what
`reply_to_events` derives; contradictions such as an explicit edit targeting a
different message or sent by a different sender fail with an invalid-input
error. When the original or its
edit is encrypted under a per-message key, the reply also carries that key
so recipients can open it. The explicit preview fields —
`reply_to_sequence_id`, `reply_to_message_id`, `reply_to_sender_id`,
`reply_to_text`, `reply_to_entities`, `reply_to_attachments` — remain as
overrides for callers that no longer hold the raw event. A reply built from
them must set `reply_to_message_id`, the original's signed message id
(`replyToMessageId` in JS, `ReplyToMessageID` in Go, `replyToMessageId` on
the JVM, `ReplyToMessageId` in .NET): recipients treat a v1 reply that
names no original as invalid, and validate one that names it against their
own copy of the original. With `reply_to_event`,
the id comes from the event, and a `reply_to_message_id` other than it fails
with an invalid-input error: recipients reject a preview whose id is not
its embedded original's.

**A reply or reaction can target one attachment.** `reply_to_attachment_id`
on `EncryptReplyParams` and `target_attachment_id` on
`EncryptReactionParams` (`replyToAttachmentId` / `targetAttachmentId` in JS,
on the JVM, and in PHP, `ReplyToAttachmentID` / `TargetAttachmentID` in Go,
`ReplyToAttachmentId` / `TargetAttachmentId` in .NET, `reply_to_attachment_id`
/ `target_attachment_id` in Rust, Python, and Ruby) name the
`attachment_id` of one attachment of the original, such as one photo of an
album; left unset, the reply or reaction is to the whole message. Each needs
the raw event (`reply_to_event` or `target_event`): the SDK decrypts it and
fails with an invalid-input error, listing the ids the original carries,
when the attachment is not among them. A reply to one attachment quotes only
that attachment in its preview, so `reply_to_attachments` must stay unset,
and recipients mark the preview invalid when the attachment it names is not
in the embedded original. A reaction to one attachment is removed with the
same `target_attachment_id`. On decrypt, a reaction or reaction removal
carries it as `target_attachment_id` (`targetAttachmentId` in JS) and a reply
preview as `replying_to_attachment_id`, omitted when unset.

The ids come from the decrypted original's `attachments`, each entry's
`attachment_id` (`attachmentId` in JS). v1 sends, this SDK's included, give
every attachment one; v0 sends carry none, so their attachments can't be
targeted.

```rust
// Rust
let reply = chat.encrypt_reply(
    &EncryptReplyParams::new(conversation_id, "this one", original_event_b64)
        .with_reply_to_attachment_id(attachment_id),
)?;
let params = EncryptReactionParams::new(original_event_b64, "👍").with_target_attachment_id(attachment_id);
let reaction = chat.encrypt_add_reaction(&params)?;
let removal = chat.encrypt_remove_reaction(&params)?; // the same attachment
```

```typescript
// JS — decrypted: content.replyingToPreview.replyingToAttachmentId, content.targetAttachmentId
const reply = chat.encryptReply({
  conversationId,
  text: "this one",
  replyToEvent: originalEventB64,
  replyToAttachmentId: attachmentId,
});
const reaction = chat.encryptAddReaction({
  emoji: "👍",
  targetEvent: originalEventB64,
  targetAttachmentId: attachmentId,
});
```

```python
# Python — decrypted: content["replying_to_preview"]["replying_to_attachment_id"],
# content["target_attachment_id"]
reply = chat.encrypt_reply(
    EncryptReplyParams(
        conversation_id, "this one", original_event_b64, reply_to_attachment_id=attachment_id
    )
)
reaction = chat.encrypt_add_reaction(
    EncryptReactionParams(original_event_b64, "👍", target_attachment_id=attachment_id)
)
```

```go
// Go — decrypted: Content.ReactionContent.TargetAttachmentID; the reply's
// TextContent.ReplyingToPreview JSON carries replying_to_attachment_id
reply, err := chat.EncryptReply(chatxdk.EncryptReplyParams{
    ConversationID:      conversationID,
    Text:                "this one",
    ReplyToEvent:        originalEventB64,
    ReplyToAttachmentID: attachmentID,
})
reaction, err := chat.EncryptAddReaction(chatxdk.EncryptReactionParams{
    TargetEvent:        originalEventB64,
    Emoji:              "👍",
    TargetAttachmentID: attachmentID,
})
```

```java
// JVM
EncryptReplyParams replyParams = new EncryptReplyParams(conversationId, "this one", originalEventB64);
replyParams.replyToAttachmentId = attachmentId;
SendPayload reply = chat.encryptReply(replyParams);
EncryptReactionParams reactionParams = new EncryptReactionParams(originalEventB64, "👍");
reactionParams.targetAttachmentId = attachmentId;
SendPayload reaction = chat.encryptAddReaction(reactionParams);
```

```csharp
// .NET
var reply = chat.EncryptReply(new EncryptReplyParams(conversationId, "this one", originalEventB64)
{
    ReplyToAttachmentId = attachmentId,
});
var reaction = chat.EncryptAddReaction(new EncryptReactionParams(originalEventB64, "👍")
{
    TargetAttachmentId = attachmentId,
});
```

```ruby
# Ruby
reply = chat.encrypt_reply(
  ChatXdk::EncryptReplyParams.new(
    conversation_id: conversation_id, text: "this one", reply_to_event: original_event_b64, reply_to_attachment_id: attachment_id
  )
)
reaction = chat.encrypt_add_reaction(
  ChatXdk::EncryptReactionParams.new(emoji: "👍", target_event: original_event_b64, target_attachment_id: attachment_id)
)
```

```php
// PHP
$reply = $chat->encryptReply(new EncryptReplyParams(
    conversationId: $conversationId, text: 'this one', replyToEvent: $originalEventB64, replyToAttachmentId: $attachmentId,
));
$reaction = $chat->encryptAddReaction(new EncryptReactionParams(
    emoji: '👍', targetEvent: $originalEventB64, targetAttachmentId: $attachmentId,
));
```

**Reactions are event-based too.** `EncryptReactionParams` (shared by add and
remove — the same params value can add and later remove the same reaction)
requires `emoji` plus a target: pass `target_event`, the base64 raw event
being reacted to, and the SDK derives `conversation_id` and
`target_message_sequence_id` from it; or set those two fields explicitly
instead.

**Edits target an event the same way.** `EncryptEditParams` requires
`updated_text` — the replacement message text — plus the same target choice
as a reaction: `target_event` (the base64 raw event of the message being
edited) or the explicit `conversation_id` / `target_message_sequence_id`
pair. Optional `entities` describe rich text in the replacement text: leaving
`entities` unset auto-extracts entities from `updated_text`, an explicit list
overrides extraction, and an explicit empty list (`[]`) sends no entities
(clearing any entities the original carried). A v1 edit also
names the original's signed message id, which receivers need to tie an edit
to a message encrypted under a per-message key: the SDK derives it from
`target_event`, and an edit built from the explicit pair sets it as
`target_message_id` (`targetMessageId` in JS and on the JVM,
`TargetMessageID` in Go, `TargetMessageId` in .NET). With `target_event`, a
`target_message_id` other than the id the event carries fails with an
invalid-input error. A v0 edit names none.
The edit is encrypted and signed like a regular message (the identity/key
overrides above apply) and returns a `SendPayload` with its own fresh
`message_id`.

> **Delivery-race warning.** Receiving clients apply an edit to their stored
> copy of the original and park it when the original has not arrived yet;
> the backend stops serving a superseded original, so an edit that reaches a
> client before the original leaves the message permanently invisible on
> that client. Give a freshly sent message a few seconds to be delivered
> before sending its first edit.

**Message deletes are signed, not encrypted.** `MessageDeleteParams`
requires `conversation_id`, the `sequence_ids` of the messages to delete,
and `delete_for_all` — `true` deletes for every participant (own messages
only), `false` only from the caller's view. No conversation key is involved:
`prepare_message_delete` returns a `PreparedAction`, the request's
`action_signatures` with one entry. The entry is an `ActionSignature`, the
same shape as the conversation-change `actionSignatures` entries (see
**Action signatures** below); its
`encodedMessageEventDetail` carries the `MessageDeleteEvent`. The optional
`sender_id` / `signing_key_version` overrides resolve from the session
identity, and a one-to-one id is signed in its canonical colon form, as
everywhere.

**Read receipts are signed, not encrypted.** `MarkConversationReadParams`
requires `conversation_id` and `seen_until_sequence_id` — the `sequence_id`
of the newest event read. A `seen_at_msec` (milliseconds since the Unix
epoch) records when it was read and defaults to the current time when unset;
the JS binding reads the JavaScript clock. Sign a receipt with
`prepare_mark_conversation_read` and send the `PreparedAction`'s
`action_signatures` on `POST /2/chat/conversations/{id}/read` as they are:
recipients on the default policy drop an unsigned receipt. The call returns
a `PreparedAction` shaped as for deletes, whose entry's
`encodedMessageEventDetail` carries the `MarkConversationReadEvent`. The
signature covers the read point and its time, so a recipient's
`decrypt_event` returns a signed receipt as a `ReadReceipt` event with
`verified` set, `seen_until_sequence_id`, and `seen_at_msec`. The identity overrides
and the canonical one-to-one id work as for deletes. Post `readAction.requestBody`
directly to `POST /2/chat/conversations/${readAction.restConversationId}/read`.

**Sending as a connected app** — pass `clientAppId` (`client_app_id` in
Rust/Python/Ruby, `ClientAppID` in Go, `ClientAppId` in .NET) once in
`setIdentity`. On every non-self 1:1 key change, send, or signed 1:1 action,
the SDK automatically infers which participant authorized your app and signs on
their behalf — no per-call connected-app argument is needed. See
[Connected apps](#connected-apps) for the full end-to-end walkthrough.

```typescript
// JS: configure once, then start 1:1s, send, and mark read without repeating connected-app details
appChat.setIdentity({ userId: appOwnerId, signingKeyVersion, clientAppId });

const conversationId = `${peerUserId}:${connectedUserId}`;

// Optional: start a new 1:1 conversation on behalf of the connected user
const prep = await appChat.prepareConversationKeyChangeAsync({ conversationId });
await xApiAsUser.post(
  `/2/chat/conversations/${prep.restConversationId}/keys`,
  prep.requestBody,
);

const payload = await appChat.encryptMessageAsync({
  conversationId,
  text: "Your order has shipped!",
});
await xApiAsUser.post(
  `/2/chat/conversations/${payload.restConversationId}/messages`,
  payload.requestBody,
);

const readAction = await appChat.prepareMarkConversationReadAsync({
  conversationId,
  seenUntilSequenceId: lastSequenceId,
});
await xApiAsUser.post(
  `/2/chat/conversations/${readAction.restConversationId}/read`,
  readAction.requestBody,
);
```

**Action signatures.** Every prepare method returns its signed actions in
the shape a request's `action_signatures` carries them, so they serialize
into the request body as they are (snake_case shown; JS returns camelCase):

```json
{
  "action_signatures": [
    {
      "message_id": "<the action's message id, generated by the SDK>",
      "encoded_message_event_detail": "<base64 MessageEventDetail>",
      "message_event_signature": {
        "signature": "<base64 ECDSA signature>",
        "signature_version": "7",
        "public_key_version": "<your signing key version>",
        "signing_public_key": "<your signing public key, as get_public_keys returns it>"
      }
    }
  ]
}
```

The Rust params structs are `#[non_exhaustive]`: build each with a
`new(…required…)` constructor and set the optional fields with its `with_*`
methods (the fields stay public):

```rust
// Rust — session identity + key cache resolve the omitted fields
chat.set_identity(&SetIdentityParams::new(my_user_id, signing_key_version))?;
chat.set_cache_keys(true); // filled by the decrypt and prepare calls

let params = EncryptMessageParams::new(conversation_id, "Hello").with_ttl_msec(86_400_000);
let payload = chat.encrypt_message(&params)?;
let message_id = payload.message_id; // generated by the SDK

// Reply / react by handing back the raw event being answered
let reply = chat.encrypt_reply(&EncryptReplyParams::new(
    conversation_id, "pong", original_event_b64,
))?;
let reaction =
    chat.encrypt_add_reaction(&EncryptReactionParams::new(original_event_b64, "👍"))?;

// Forward the original's full text (and its entities and re-uploaded files)
// to another conversation, with a comment
let forward = chat.encrypt_forward(
    &EncryptForwardParams::new(other_conversation_id, original_text).with_text("look at this"),
)?;
```

```typescript
// JS
chat.setIdentity({ userId: myUserId, signingKeyVersion });
chat.setCacheKeys(true);

const payload = chat.encryptMessage({
  conversationId,
  text: "Hello",
  ttlMsec: 86_400_000,
});
const messageId = payload.messageId; // generated by the SDK

const reply = chat.encryptReply({
  conversationId,
  text: "pong",
  replyToEvent: originalEventB64,
});
const reaction = chat.encryptAddReaction({ emoji: "👍", targetEvent: originalEventB64 });
const forward = chat.encryptForward({
  conversationId: otherConversationId,
  forwardedText: originalText,
  text: "look at this",
});
```

```python
# Python — params classes: required fields positional, optionals as keywords
from chat_xdk import (
    EncryptForwardParams,
    EncryptMessageParams,
    EncryptReactionParams,
    EncryptReplyParams,
    SetIdentityParams,
)

chat.set_identity(SetIdentityParams(my_user_id, signing_key_version))
chat.set_cache_keys(True)

payload = chat.encrypt_message(
    EncryptMessageParams(conversation_id, "Hello", ttl_msec=86_400_000)
)
message_id = payload.message_id  # generated by the SDK

reply = chat.encrypt_reply(EncryptReplyParams(conversation_id, "pong", original_event_b64))
reaction = chat.encrypt_add_reaction(EncryptReactionParams(original_event_b64, "👍"))
forward = chat.encrypt_forward(
    EncryptForwardParams(other_conversation_id, original_text, text="look at this")
)
```

```go
// Go
chat.SetIdentity(chatxdk.SetIdentityParams{UserID: myUserID, SigningKeyVersion: signingKeyVersion})
chat.SetCacheKeys(true)

ttl := int64(86_400_000)
payload, err := chat.EncryptMessage(chatxdk.EncryptMessageParams{
    ConversationID: conversationID,
    Text:           "Hello",
    TTLMsec:        &ttl,
})
messageID := payload.MessageID // generated by the SDK

reply, err := chat.EncryptReply(chatxdk.EncryptReplyParams{
    ConversationID: conversationID,
    Text:           "pong",
    ReplyToEvent:   originalEventB64,
})
reaction, err := chat.EncryptAddReaction(chatxdk.EncryptReactionParams{TargetEvent: originalEventB64, Emoji: "👍"})
forward, err := chat.EncryptForward(chatxdk.EncryptForwardParams{
    ConversationID: otherConversationID,
    ForwardedText:  originalText,
    Text:           "look at this",
})
```

```java
// JVM — required fields in the constructor, optionals as public fields
chat.setIdentity(new SetIdentityParams(myUserId, signingKeyVersion));
chat.setCacheKeys(true);

EncryptMessageParams message = new EncryptMessageParams(conversationId, "Hello");
message.ttlMsec = 86_400_000L;
SendPayload payload = chat.encryptMessage(message);
String messageId = payload.messageId; // generated by the SDK

SendPayload reply = chat.encryptReply(new EncryptReplyParams(conversationId, "pong", originalEventB64));
SendPayload reaction = chat.encryptAddReaction(new EncryptReactionParams(originalEventB64, "👍"));
EncryptForwardParams forwardParams = new EncryptForwardParams(otherConversationId, originalText);
forwardParams.text = "look at this";
SendPayload forward = chat.encryptForward(forwardParams);
```

```csharp
// .NET — required fields in the constructor, optionals as init properties
chat.SetIdentity(new SetIdentityParams(myUserId, signingKeyVersion));
chat.SetCacheKeys(true);

var payload = chat.EncryptMessage(new EncryptMessageParams(conversationId, "Hello") { TtlMsec = 86_400_000 });
var messageId = payload.MessageId; // generated by the SDK

var reply = chat.EncryptReply(new EncryptReplyParams(conversationId, "pong", originalEventB64));
var reaction = chat.EncryptAddReaction(new EncryptReactionParams(originalEventB64, "👍"));
var forward = chat.EncryptForward(new EncryptForwardParams(otherConversationId, originalText)
{
    Text = "look at this",
});
```

```ruby
# Ruby
chat.set_identity(ChatXdk::SetIdentityParams.new(user_id: my_user_id, signing_key_version: signing_key_version))
chat.set_cache_keys(true)

payload = chat.encrypt_message(
  ChatXdk::EncryptMessageParams.new(conversation_id: conversation_id, text: "Hello", ttl_msec: 86_400_000)
)
message_id = payload.message_id # generated by the SDK

reply = chat.encrypt_reply(ChatXdk::EncryptReplyParams.new(conversation_id: conversation_id, text: "pong", reply_to_event: original_event_b64))
reaction = chat.encrypt_add_reaction(ChatXdk::EncryptReactionParams.new(emoji: "👍", target_event: original_event_b64))
forward = chat.encrypt_forward(
  ChatXdk::EncryptForwardParams.new(conversation_id: other_conversation_id, forwarded_text: original_text, text: "look at this")
)
```

```php
// PHP
$chat->setIdentity(new SetIdentityParams($myUserId, $signingKeyVersion));
$chat->setCacheKeys(true);

$payload = $chat->encryptMessage(new EncryptMessageParams($conversationId, 'Hello', ttlMsec: 86_400_000));
$messageId = $payload->messageId; // generated by the SDK

$reply = $chat->encryptReply(new EncryptReplyParams($conversationId, 'pong', replyToEvent: $originalEventB64));
$reaction = $chat->encryptAddReaction(new EncryptReactionParams('👍', targetEvent: $originalEventB64));
$forward = $chat->encryptForward(new EncryptForwardParams($otherConversationId, $originalText, text: 'look at this'));
```

### Connected apps

A connected app lets a user manage their encrypted X Chat conversations through
a third-party platform without sharing their private keys. Once the user
authorizes the app via OAuth with DM access, X automatically includes the app
in `GET /2/users/{id}/public_keys`. Pass that response straight to the SDK as
usual — the SDK verifies the app's keys and signatures for you.

In connected-app mode, this SDK supports **non-self 1:1** conversations and
**group** conversations (`g…`), while rejecting self-DMs and bare user IDs so a
connected-app session never falls back to signing as the app owner:

- **Non-self 1:1 conversations:** supports starting or rotating conversation
  keys (`prepareConversationKeyChange` and `recoverSend` with
  `recipientKeyChanged`), signing encrypted messages (messages, replies,
  forwards, reactions, and edits), and signing actions (read receipts, message
  deletes, conversation archive/unarchive, conversation delete, message TTL,
  screen capture, and mute/unmute). The SDK infers `senderId` from the two
  participants' public keys (requiring `senderId` only when both participants
  authorize the app).
- **Group conversations (`g…`):** supports encrypted messages, conversation
  actions, group actions (`prepareGroup*`), and group key changes
  (`prepareGroupCreate`, `prepareGroupMembersChange`,
  `prepareGroupMembersRemove`, `prepareConversationKeyChange`, and
  `recoverSend` with `recipientKeyChanged`). For group sends and actions on a
  `g…` conversation ID, pass `senderId` explicitly so the SDK knows which
  connected user to act on behalf of (validated against that user's
  `connected_apps` and never equal to the app owner). Group key-change calls
  infer `senderId` when a single member authorizes the app, or accept
  `senderId` explicitly when multiple members do.

  **Current X API limits for connected apps in groups:** the SDK signs all group
  sends, actions, and key changes uniformly, but the X API currently rejects
  connected-app group archive and unarchive, connected-app group message deletes
  with `deleteForAll: true` (delete-for-self in groups and both delete modes and
  archive/unarchive in non-self 1:1s work), and does not yet support
  connected-app group key creation, key rotation, or member add/remove (group
  key changes also omit `connected_app_conversation_keys`). Use a direct-account
  session without `clientAppId` for those operations until the X API enables
  them.

#### 1. Set up the connected app's session once

Use a dedicated `Chat` session with the **app owner's** own keys and pass
`clientAppId` to `setIdentity` to turn on connected-app mode (no user private
keys are ever loaded or shared). Connected-app mode applies to the whole `Chat`
session, so if the app owner also sends its own direct messages, use a separate
`Chat` instance without `clientAppId`:

```typescript
import { createChat, type PublicKeyRecords } from "@xdevplatform/chat-xdk-server";

async function fetchPublicKeys(userIds: string[]): Promise<PublicKeyRecords> {
  const records: PublicKeyRecords = {};
  for (const userId of userIds) {
    const res = await xApi.get(`/2/users/${userId}/public_keys`);
    if (res.data?.length) records[userId] = res.data;
  }
  return records;
}

const appChat = await createChat({ resolvePublicKeys: fetchPublicKeys });
appChat.importKeys({ keys: appOwnerKeyBytes, signingKeyVersion: appOwnerKeyVersion });
appChat.setIdentity({
  userId: appOwnerId,
  signingKeyVersion: appOwnerKeyVersion,
  clientAppId,
});
```

**Choosing how to supply public keys:**
- **`resolvePublicKeys` hook (recommended for servers)** — fetches each
  participant's public keys on demand and caches them across conversations.
  Pairs with the `*Async` calls in JS and .NET (and runs automatically on all
  calls in Rust, Python, Go, JVM, Ruby, and PHP).
- **`addPublicKeys` up front** — preload the participants' records yourself
  when you already fetched them (e.g. from your own cache) or want synchronous
  calls (`prepareConversationKeyChange`, `encryptMessage`,
  `prepareMarkConversationRead`) to never do I/O.

#### 2. Starting or rotating a 1:1 conversation (user, peer, or connected app)

When a user, their peer, or the connected app starts a new 1:1 conversation (or
rotates its key) with `prepareConversationKeyChangeAsync`, post
`prep.requestBody` straight to
`POST /2/chat/conversations/${prep.restConversationId}/keys`. `requestBody` is
already in the X API's `snake_case` shape, automatically includes connected-app
key copies when any participant has them, signs with the connected app's key in
connected-app mode, and never contains the secret conversation key:

```typescript
// Start or rotate a 1:1 on behalf of the connected user
const prep = await appChat.prepareConversationKeyChangeAsync({
  conversationId: `${peerId}:${userId}`,
});

// Broken connected-app entries never block a 1:1 — log or alert if any were skipped.
if (prep.skippedConnectedApps?.length) {
  console.warn("Skipped invalid connected apps:", prep.skippedConnectedApps);
}

await xApiAsUser.post(`/2/chat/conversations/${prep.restConversationId}/keys`, prep.requestBody);
```

When a 1:1 send fails with `recipient-key-changed` (including when a
participant rotated keys or a participant's `connected_apps` changed) or a
1:1 key change fails with stale participant or connected-app keys, evict both
participants from any caller-side public-key TTL cache (for example
`shared.invalidate([peerId, userId])`), call
`recoverSendAsync({ conversationId, problem: "recipientKeyChanged" })`, and
post `recovery.keyChange.requestBody` to
`/2/chat/conversations/${recovery.keyChange.restConversationId}/keys` before
re-encrypting and retrying (cap to one retry per attempt).

**`requestBody` vs individual fields:**
- **Prefer `requestBody` + `restConversationId`** when calling the X API
  directly — you cannot forget `connected_app_conversation_keys`, accidentally
  include the secret `conversationKey`, or mismatch `snake_case` field names.
- **Individual fields** (`conversationKeyVersion`,
  `conversationParticipantKeys`, `connectedAppConversationKeys`,
  `actionSignatures`) remain available if your HTTP client (such as a typed
  wrapper) takes camelCase arguments.
- **Handling `skippedConnectedApps`:** if a participant's public-keys record
  contains a broken connected-app entry, the SDK skips only that entry so the
  1:1 conversation still works, and lists `{ clientAppId, reason }` in
  `prep.skippedConnectedApps` so you can log or alert on it.

(Group prepares and self-DMs omit connected apps automatically.)

#### 3. Read the user's 1:1 messages in the connected app

Call `GET /2/chat/conversations/{id}/events` with the user's OAuth token
and pass the returned events (including `meta.conversation_key_events`) straight
into `decryptEventsAsync` on `appChat`. The connected app decrypts the
conversation with its own identity — no special parameters are needed:

```typescript
const page = await xApiAsUser.get(
  `/2/chat/conversations/${peerId}-${userId}/events`,
);
const events = [
  ...(page.meta?.conversation_key_events ?? []),
  ...(page.data ?? []).map((e) => e.encoded_event),
];

const { events: decrypted } = await appChat.decryptEventsAsync({ events });
for (const { event: ev } of decrypted) {
  if (ev.type === "message") {
    console.log(ev.senderId, ev.content?.text);
  }
}
```

#### 4. Send messages and 1:1 actions as the user

Because `clientAppId` was set in `setIdentity`, just call `encryptMessageAsync`
(or `encryptReplyAsync`, `encryptForwardAsync`, `encryptAddReactionAsync`,
`encryptRemoveReactionAsync`, `encryptEditAsync`) or any 1:1 action prepare
method (`prepareMarkConversationReadAsync`, `prepareMessageDeleteAsync`,
`prepareConversationArchiveAsync`, `prepareConversationDeleteAsync`,
`prepareMessageTtlChangeAsync`, `prepareMessageTtlRemoveAsync`,
`prepareScreenCaptureAsync`, `prepareConversationMuteAsync`) with the 1:1
conversation ID. The SDK checks both participants' public keys, infers which
participant authorized your app, and signs on their behalf. Post `requestBody`
directly with the user's OAuth token:

```typescript
const conversationId = `${peerId}:${userId}`;

// Reply to the peer — the SDK infers userId automatically
const payload = await appChat.encryptMessageAsync({
  conversationId,
  text: "Your order has shipped!",
});
await xApiAsUser.post(
  `/2/chat/conversations/${payload.restConversationId}/messages`,
  payload.requestBody,
);

// Mark the conversation read on behalf of the user
const readAction = await appChat.prepareMarkConversationReadAsync({
  conversationId,
  seenUntilSequenceId: lastSequenceId,
});
await xApiAsUser.post(
  `/2/chat/conversations/${readAction.restConversationId}/read`,
  readAction.requestBody,
);

// Delete a message or archive/delete/mute/configure TTL/screen capture on the 1:1
const deleteAction = await appChat.prepareMessageDeleteAsync({
  conversationId,
  sequenceIds: [messageSequenceId],
  deleteForAll: true,
});
await xApiAsUser.post(
  `/2/chat/conversations/${deleteAction.restConversationId}/messages/delete`,
  deleteAction.requestBody,
);
```

**Sync vs async in connected-app mode:**
- **Async (`prepareConversationKeyChangeAsync`, `recoverSendAsync`,
  `encrypt*Async`, `prepareMarkConversationReadAsync`,
  `prepareMessageDeleteAsync`, `prepareConversationArchiveAsync`,
  `prepareConversationDeleteAsync`, `prepareMessageTtlChangeAsync`,
  `prepareMessageTtlRemoveAsync`, `prepareScreenCaptureAsync`,
  `prepareConversationMuteAsync`, and `prepareGroup*Async` in JS and .NET):**
  automatically calls your `resolvePublicKeys` hook if required public keys
  aren't loaded yet.
- **Sync (`prepareConversationKeyChange`, `recoverSend`, `encrypt*`,
  `prepareMarkConversationRead`, `prepareMessageDelete`,
  `prepareConversationArchive`, `prepareConversationDelete`,
  `prepareMessageTtlChange`, `prepareMessageTtlRemove`,
  `prepareScreenCapture`, `prepareConversationMute`, and `prepareGroup*` in JS
  and .NET):** uses only public keys already stored via `addPublicKeys` (or
  earlier `decryptEvents*` calls) and throws a clear error if required keys are
  missing. In Rust, Python, Go, JVM, Ruby, and PHP, the synchronous methods call
  the `resolve_public_keys` hook directly when one is set.

**When to pass `senderId`:**
- Leave `senderId` omitted in normal 1:1s — the SDK picks the one participant
  whose `connected_apps` lists your `clientAppId`.
- Pass `senderId: userId` in a 1:1 if **both** participants happen to authorize
  the same connected app (otherwise the SDK throws and asks you to choose).
- Pass `senderId: userId` on every group (`g…`) send or action (group key-change
  calls infer `senderId` when a single member authorizes the app, or accept
  `senderId` explicitly when multiple members do).
- Any explicit `senderId` must authorize your `clientAppId` (and be a
  participant of any 1:1) and cannot be the app owner. In connected-app mode,
  the SDK never falls back to sending as the app owner and rejects self-DMs and
  bare user IDs without `senderId`. Use a separate `Chat` instance without
  `clientAppId` for the app owner's own direct messages and self-DMs.

#### 5. Recipients decrypt and verify with no extra code

On the peer's (or connected user's) side, call `decryptEventsAsync` or
`decryptEvent` as usual. As long as the SDK has the user's public-keys record
(via `resolvePublicKeys`, `addPublicKeys`, or `signingKeys`), the SDK verifies
the connected app's key changes, messages, and signed 1:1 and group actions automatically:

```typescript
const event = peerChat.decryptEvent({ eventB64 });
// event.type === "message"
// event.verified === true
// event.senderId === userId
// event.content?.text === "Your order has shipped!"
```

For protocol and wire details, see [`docs/CRYPTO.md`](CRYPTO.md).

### Files (Media)

| # | Method | Rust | JS | Python | Go | JVM | .NET | Ruby | PHP |
|---|--------|------|-----|--------|-----|------|------|------|-----|
| 33 | **encrypt_file** | `encrypt_file(&EncryptFileParams) → Vec<u8>` | `encryptFile(params)` / `encryptFileAsync(params)` → `Uint8Array` | `encrypt_file(EncryptFileParams) → bytes` | `EncryptFile(EncryptFileParams) ([]byte, error)` | `encryptFile(EncryptFileParams)` → `byte[]` | `EncryptFile(EncryptFileParams)` / `EncryptFileAsync(…)` → `byte[]` | `encrypt_file(EncryptFileParams)` → binary `String` | `encryptFile(EncryptFileParams)` → binary `string` |
| 34 | **file_encryptor** | `file_encryptor(&FileEncryptorParams) → FileEncryptor` | `fileEncryptor(params)` / `fileEncryptorAsync(params)` → `FileEncryptor` | `file_encryptor(FileEncryptorParams) → FileEncryptor` | `FileEncryptor(FileEncryptorParams) (*FileEncryptor, error)` | `fileEncryptor(FileEncryptorParams)` → `FileEncryptor` | `FileEncryptor(FileEncryptorParams)` / `FileEncryptorAsync(…)` → `FileEncryptor` | `file_encryptor(FileEncryptorParams)` → `FileEncryptor` (or block) | `fileEncryptor(FileEncryptorParams)` → `FileEncryptor` |
| 35 | **decrypt_file** | `decrypt_file(DecryptFileParams) → Vec<u8>` | `decryptFile(params: DecryptFileParams) → Uint8Array` | `decrypt_file(DecryptFileParams) → bytes` | `DecryptFile(DecryptFileParams) ([]byte, error)` | `decryptFile(DecryptFileParams)` → `byte[]` | `DecryptFile(DecryptFileParams)` → `byte[]` | `decrypt_file(DecryptFileParams)` → binary `String` | `decryptFile(DecryptFileParams)` → binary `string` |
| 36 | **file_decryptor** | `file_decryptor(FileDecryptorParams) → FileDecryptor` | `fileDecryptor(params: FileDecryptorParams) → FileDecryptor` | `file_decryptor(FileDecryptorParams) → FileDecryptor` | `FileDecryptor(FileDecryptorParams) (*FileDecryptor, error)` | `fileDecryptor(FileDecryptorParams)` → `FileDecryptor` | `FileDecryptor(FileDecryptorParams)` → `FileDecryptor` | `file_decryptor(FileDecryptorParams)` → `FileDecryptor` (or block) | `fileDecryptor(FileDecryptorParams)` → `FileDecryptor` |
| 63 | **encrypt_file_with_key** | `encrypt_file_with_key(&EncryptFileWithKeyParams) → Vec<u8>` | `encryptFileWithKey(params: EncryptFileWithKeyParams) → Uint8Array` | `encrypt_file_with_key(EncryptFileWithKeyParams) → bytes` | `EncryptFileWithKey(EncryptFileWithKeyParams) ([]byte, error)` | `encryptFileWithKey(EncryptFileWithKeyParams)` → `byte[]` | `EncryptFileWithKey(EncryptFileWithKeyParams)` → `byte[]` | `encrypt_file_with_key(EncryptFileWithKeyParams)` → binary `String` | `encryptFileWithKey(EncryptFileWithKeyParams)` → binary `string` |
| 64 | **decrypt_file_with_key** | `decrypt_file_with_key(&DecryptFileWithKeyParams) → Vec<u8>` | `decryptFileWithKey(params: DecryptFileWithKeyParams) → Uint8Array` | `decrypt_file_with_key(DecryptFileWithKeyParams) → bytes` | `DecryptFileWithKey(DecryptFileWithKeyParams) ([]byte, error)` | `decryptFileWithKey(DecryptFileWithKeyParams)` → `byte[]` | `DecryptFileWithKey(DecryptFileWithKeyParams)` → `byte[]` | `decrypt_file_with_key(DecryptFileWithKeyParams)` → binary `String` | `decryptFileWithKey(DecryptFileWithKeyParams)` → binary `string` |

**Which call.** A file attached to a message goes through `encrypt_file`
and `decrypt_file` (or their incremental forms): the app passes the message,
and the SDK finds the attachment in `event_b64` and derives the file's key
from it, so the app never handles a file key. A file under a key the app
already holds, outside any message, goes through `encrypt_file_with_key`
and `decrypt_file_with_key`: a group's avatar image, which X clients encrypt
under the conversation key whose version the avatar change signs next to
the avatar URL (see
[`prepare_group_avatar_change`](#prepare_group_avatar_change)), or an app's
own files at rest under a key it keeps. These take the raw 32-byte key and
encrypt the file under the key itself, with nothing derived from a message,
in the same [file format](CRYPTO.md#6-file-encryption) as a message's files,
the one 0.5.x `encrypt_stream` writes.

The message file calls take the key the way the message calls do: a send
takes the one key its message was encrypted under, and a receive takes the
conversation's key map, as `decrypt_event` does. The calls under a key take
the key itself (names per language idiom):

| Params | Fields |
|---|---|
| `EncryptFileParams` | `file`, `event_b64`, `media_hash_key`; optional `conversation_key` + `conversation_key_version` |
| `FileEncryptorParams` | `event_b64`, `media_hash_key`; optional `conversation_key` + `conversation_key_version` |
| `DecryptFileParams` | `encrypted`, `event_b64`, `media_hash_key`; optional `conversation_keys` |
| `FileDecryptorParams` | `event_b64`, `media_hash_key`; optional `conversation_keys` |
| `EncryptFileWithKeyParams` | `file`, `key` |
| `DecryptFileWithKeyParams` | `encrypted`, `key` |

`event_b64` is the base64 event of the message that carries the file and
`media_hash_key` the file's media hash key. On a send, `conversation_key` and
`conversation_key_version` are the raw 32-byte key the message was encrypted
under and its version, set together as on `EncryptMessageParams`; with both
unset they resolve from the key cache. On a receive, `conversation_keys` is
the conversation's key map (version → raw 32-byte key); left out or empty,
the map is the conversation's keys in the key cache, and a map that is
passed is the only source. Each file of a
message is encrypted under its own key, derived from the message's key and
the file's attachment (see [CRYPTO.md — Media Keys](CRYPTO.md#media-keys)),
so a file encrypted for another message or attachment does not decrypt.
`key` is the raw 32-byte key itself, such as a conversation key: nothing is
derived from it, so every file encrypted under it opens with it.

**Sending files.** Uploading and downloading media via `/2/chat/media/*`
requires the OAuth 2.0 `media` scope in addition to the DM scopes
(`dm.read`, `dm.write`). A message with files is built before its files are
encrypted:

1. Start each file's upload to the conversation's media store
   (`POST /2/chat/media/upload/initialize`, with `total_bytes` set to
   `encrypted_file_size` of the file's size) and keep the returned
   `media_hash_key`. A media hash key names one file of one message: start a
   new upload for each file of each message.
2. Encrypt the message with `encrypt_message` or `encrypt_reply`, its
   attachments naming those media hash keys.
3. Encrypt each file with `encrypt_file` or `file_encryptor`: pass the
   payload's `event_b64`, the file's `media_hash_key`, and the conversation
   key and version the message was encrypted under (or neither, to resolve
   them from the key cache). The SDK finds the file in the message and
   encrypts it under that attachment's key.
4. Upload each encrypted file and finish its upload
   (`POST /2/chat/media/upload/{session_id}/append`, then
   `POST /2/chat/media/upload/{session_id}/finalize`), then send the message
   (`POST /2/chat/conversations/{id}/messages`).

The order of the uploads does not matter, and the file calls need no session
identity: the sender, message id and key version come from `event_b64`. If
you build the message again (for example after a restart), the same files,
sender, conversation and key give the same message id, so files already
encrypted for it stay valid.

In the examples, `api.post(path, body)` and `api.get(path)` stand for your
HTTP client, sending requests to `https://api.x.com` + `path` with your user
access token: `post` sends `body` as JSON, with its keys in snake_case, and
returns the parsed response, and `get` returns the response body's bytes.
The upload requests take `conversation_id` in its colon form, and URL paths
take a conversation id in its hyphen form.

```js
const totalBytes = encryptedFileSize(photo.length);
const { data: upload } = await api.post("/2/chat/media/upload/initialize", {
  conversation_id: conversationId, total_bytes: totalBytes,
});
const mediaHashKey = upload.media_hash_key;
const payload = chat.encryptMessage({
  conversationId,
  text: "a photo",
  attachments: [{ attachment_type: "media", media_hash_key: mediaHashKey, width, height, filesize_bytes: totalBytes, filename: "photo.jpg", media_type: 1 }],
});
const encrypted = chat.encryptFile({
  file: photo,
  eventB64: payload.eventB64,
  conversationKey,
  conversationKeyVersion,
  mediaHashKey,
});
await api.post(`/2/chat/media/upload/${upload.session_id}/append`, {
  conversation_id: conversationId, media_hash_key: mediaHashKey,
  segment_index: 0, media: bytesToBase64(encrypted),
});
await api.post(`/2/chat/media/upload/${upload.session_id}/finalize`, {
  conversation_id: conversationId, media_hash_key: mediaHashKey, num_parts: "1",
});
await api.post(`/2/chat/conversations/${conversationId.replaceAll(":", "-")}/messages`, {
  message_id: payload.messageId,
  encoded_message_create_event: payload.encodedMessageCreateEvent,
  encoded_message_event_signature: payload.encodedMessageEventSignature,
  xdk_version: payload.xdkVersion,
});
```

A larger file goes up in several `append` requests, `segment_index` 0, 1
and so on (the examples send 3 MB segments), with their count as
`num_parts`.

**Receiving files.** Downloading media from `/2/chat/media/{conversation_id}/{media_hash_key}`
requires the OAuth 2.0 `media` scope in addition to the DM scopes
(`dm.read`, `dm.write`). Pass the base64 event of the message that carries the
file and the conversation's key map — the same two values `decrypt_event`
takes — plus the file's `media_hash_key` from the decrypted message: one of
its media attachments, a link card's banner or favicon (both listed in
`media_hashes`), or media quoted in its reply preview. The SDK finds that
attachment in the event, picks the key for the message's version from the
map, and derives the file's key: newer clients encrypt each attachment under
its own key derived from the message, and older messages encrypt media under
the conversation key. Everything comes from these values, so any instance can
decrypt any file at any time, before or after the message itself. Signatures
are not checked here; use the `verified` flag from `decrypt_event`.

**Media a reply quotes.** A reply's preview lists the media of the message it
quotes, and the reply's event opens those files too. A reply that embeds the
quoted message gives the file's key through it. A reply can also only name
the quoted message, by its sender and message id, as replies from X clients
can. The preview then does not say which key that message is under, so the
SDK tries the file under each key the preview and the key map give: for each
key version in the map, the reply's own first, the key of an attachment of a
message with its own key, derived from the preview's sender, message id and
attachment (its id, or without one its position in the preview), then the
conversation key itself, which older messages encrypt media under. The file
is authenticated, so only its own key decrypts it. Pass the conversation's
whole key map: the quoted message can be under an older key version than the
reply.

A file opened through a preview that embeds no message is not checked
against the quoted message. `reply_preview_validation` is absent for such a
preview, and every member of the conversation holds its keys, so a member
can upload a file that opens this way and show it as another member's.
Treat it as what the reply claims to quote. To check that a file belongs to
the quoted message, decrypt it with that message's own event.

```js
const keys = result.conversationKeys.keys;
const message = chat.decryptEvent({ eventB64, conversationKeys: keys });
for (const { mediaHashKey } of message.mediaHashes ?? []) {
  const encrypted = await api.get(`/2/chat/media/${message.conversationId.replaceAll(":", "-")}/${mediaHashKey}`);
  const plaintext = chat.decryptFile({ encrypted, eventB64, conversationKeys: keys, mediaHashKey });
}
```

**Files under a key you hold.** Pass the file and the raw 32-byte key to
`encrypt_file_with_key`, and the downloaded bytes and the same key to
`decrypt_file_with_key`. The encrypted size is `encrypted_file_size` of the
file's size, as for a message's file. A group avatar's key is the
conversation key for the version its avatar change names; the full flow is
under [`prepare_group_avatar_change`](#prepare_group_avatar_change). Files
0.5.x apps encrypted with `encrypt_stream` or a stream encryptor open with
`decrypt_file_with_key`, and 0.5.x `decrypt_stream` opens the files
`encrypt_file_with_key` returns. An empty file encrypts to its 24-byte
header alone, which nothing authenticates, so any 24 bytes decrypt to an
empty file under any key, a file cut to its header included: when the file
can't be empty, as an avatar image can't, treat an empty result as a
failure.

```js
const encrypted = chat.encryptFileWithKey({ file: image, key: conversationKey });
// … upload `encrypted`; later, download it as `downloaded` …
const opened = chat.decryptFileWithKey({ encrypted: downloaded, key: conversationKey });
```

**Whole file or incremental.** `encrypt_file` and `decrypt_file` process the
whole file in memory, and so do `encrypt_file_with_key` and
`decrypt_file_with_key`, which have no incremental form: read a file under a
key whole. `file_encryptor` and `file_decryptor` return an
incremental object for large files, so memory stays bounded by the chunk
size: feed chunks with `push`, then call `finish` once. The encryptor's
`finish` emits the final frame, without which the file does not decrypt. The
decryptor's `finish` errors if the file ended before its final frame
(truncation detection), so output from `push` must not be treated as complete
until `finish` succeeds. The native bindings (Go, JVM, .NET, Ruby, PHP) free the object
via `Close`/`close`/`Dispose`. In JS/WASM, `finish()` consumes and frees the
object; call `free()` only when abandoning a file without finishing it
(calling it after `finish()` throws).

The file calls raise an error that says what to pass instead when:

- (under a key) `key` is not 32 bytes: kind `invalid_input`;
- (decrypting under a key) the bytes are not a complete file encrypted under `key` (another key's file, corrupted, or truncated): kind `decryption`;
- (encrypting) `conversation_key_version` is not the message's key version, `conversation_key` is not 32 bytes, or only one of the two is set;
- (decrypting) the key map has no key for the message's version (the error names the version), or an entry is not a 32-byte key;
- `media_hash_key` is empty, or is not one of the message's files (the error lists the media hash keys that are);
- the event is not a message, is an edit, reaction or other entry without files, or is a message with no files;
- (encrypting) `media_hash_key` names media the reply quotes: that file belongs to the quoted message, so there is nothing to encrypt;
- (decrypting) the bytes are not the file's complete encrypted form: another file, corrupted, or truncated;
- (decrypting) the message is not encrypted, so neither is its media: use the downloaded bytes as they are;
- (decrypting) a reply shows quoted media without embedding the quoted message, and the bytes are under none of the keys its preview and the key map give: pass the key map with the quoted message's key version, or the quoted message's own event.

### Group Metadata

| # | Method | Rust | JS | Python | Go | JVM | .NET | Ruby | PHP |
|---|--------|------|-----|--------|-----|------|------|------|-----|
| 37 | **decrypt** | `(&str, &Key) → String` | `(string, Uint8Array) → string` | `(str, bytes) → str` | `Decrypt(ciphertextB64 string, conversationKey []byte) (string, error)` — UTF-8 plaintext | `decrypt(String, byte[])` → `String` | `Decrypt(string, byte[])` → `string` | `decrypt(ciphertext_b64, conversation_key)` → UTF-8 `String` | `decrypt(string $ciphertextB64, string $conversationKey)` → UTF-8 `string` |

The X API returns a group's title and description (`group_name` and
`group_description` on a conversation) encrypted under the conversation key.
`decrypt(ciphertext_b64, key)` decrypts one with XSalsa20-Poly1305 under the
raw key of the version it was encrypted under, and returns the UTF-8
plaintext. A title a 0.5.x app set is plaintext: when `decrypt` fails on a
title, show the value as the API returns it. The avatar (`group_avatar_url`)
is a media URL, not encrypted; the image it points to is, and it opens with
[`decrypt_file_with_key`](#files-media) under the conversation key for the
version its avatar change names. Group creates and changes need no separate
call: `prepare_group_create`,
`prepare_group_members_change`, `prepare_group_title_change` and
`prepare_group_description_change` encrypt the value, and `decrypt_event`
decrypts a received create or change.

Wire format: `base64(nonce[24B] || poly1305_tag[16B] || ciphertext)` — same as message content encryption.

```typescript
// JS — decrypt group name from API response
const groupName = chat.decrypt(conversation.groupName, conversationKey);
```

```python
# Python
group_name = chat.decrypt(conversation["group_name"], conv_key)
```

### Signing

| # | Method | Rust | JS | Python | Go | JVM | .NET | Ruby | PHP |
|---|--------|------|-----|--------|-----|------|------|------|-----|
| 38 | **sign** | `(&[u8]) → Vec<u8>` | `(Uint8Array) → Uint8Array` | `(bytes) → bytes` | `Sign(data []byte) ([]byte, error)` | `sign(byte[])` → `byte[]` | `Sign(byte[])` → `byte[]` | `sign(data)` → binary `String` | `sign(string $data)` → binary `string` |
| 39 | **verify** | `(pk_b64, &[u8] sig, &[u8] data) → bool` | `(pk_b64, Uint8Array sig, Uint8Array data) → boolean` | `(pk_b64, bytes sig, bytes data) → bool` | `Verify(publicKeyB64 string, signature, data []byte) (bool, error)` | `verify(String publicKeyB64, byte[] signature, byte[] data)` | `Verify(string publicKeyB64, byte[] signature, byte[] data)` | `verify(public_key_b64, signature, data)` → `Boolean` | `verify(string $publicKeyB64, string $signature, string $data)` → `bool` |
| 40 | **verify_key_binding** | `(identity_b64, signing_b64, sig_b64) → bool` | `verifyKeyBinding(identityB64, signingB64, sigB64) → boolean` | `verify_key_binding(identity_b64, signing_b64, sig_b64) → bool` | `VerifyKeyBinding(identityB64, signingB64, sigB64 string) (bool, error)` | `verifyKeyBinding(String, String, String)` | `VerifyKeyBinding(string, string, string)` | `verify_key_binding(identity_b64, signing_b64, sig_b64)` → `Boolean` | `verifyKeyBinding(string $identityB64, string $signingB64, string $sigB64)` → `bool` |
| 41 | **matches_registered_key** | `(public_key_b64) → bool` | `matchesRegisteredKey(publicKeyB64) → boolean` | `matches_registered_key(public_key_b64) → bool` | `MatchesRegisteredKey(publicKeyB64 string) (bool, error)` | `matchesRegisteredKey(String)` | `MatchesRegisteredKey(string)` | `matches_registered_key?(public_key_b64)` → `Boolean` | `matchesRegisteredKey(string $publicKeyB64)` → `bool` |

Conversation-key changes, group creates, and group member-adds are signed by the
one-call prepare methods (`prepare_conversation_key_change`,
`prepare_group_create`, `prepare_group_members_change`), which return the
`actionSignatures` ready to POST. Group create and member-add each return two
signatures (a conversation-key change plus the group change). Message deletes
and read receipts are signed by `prepare_message_delete` and
`prepare_mark_conversation_read`, which each return a `PreparedAction` with
one entry in its `actionSignatures`; archiving and unarchiving a conversation
are signed by `prepare_conversation_archive`, which does the same.
Muting and unmuting are signed by `prepare_conversation_mute`, which does the
same, for the signer's own self conversation.

### Utilities

Common helpers exported as module-level functions (Rust crate root / JS module / Python module / **Ruby `ChatXdk` module** / **Go `chatxdk` package** / **JVM, .NET, and PHP `ChatXdkUtilities` classes**):

| # | Function | Rust | JS | Python | Go | JVM | .NET | Ruby | PHP |
|---|----------|------|-----|--------|-----|------|------|------|-----|
| 42 | **bytes_to_base64** | `(&[u8]) → String` | `bytesToBase64(Uint8Array) → string` | `bytes_to_base64(bytes) → str` | `BytesToBase64(data []byte) (string, error)` | `ChatXdkUtilities.bytesToBase64(byte[])` | `ChatXdkUtilities.BytesToBase64(ReadOnlySpan<byte>)` | `ChatXdk.bytes_to_base64(data)` → `String` | `ChatXdkUtilities::bytesToBase64(string)` → `string` |
| 43 | **base64_to_bytes** | `(&str) → Option<Vec<u8>>` | `base64ToBytes(string) → Uint8Array?` | `base64_to_bytes(str) → bytes?` | `Base64ToBytes(b64 string) ([]byte, error)` | `ChatXdkUtilities.base64ToBytes(String)` | `ChatXdkUtilities.Base64ToBytes(string)` | `ChatXdk.base64_to_bytes(b64)` → binary `String` | `ChatXdkUtilities::base64ToBytes(string)` → binary `string` |
| 44 | **bytes_to_hex** | `(&[u8]) → String` | `bytesToHex(Uint8Array) → string` | `bytes_to_hex(bytes) → str` | `BytesToHex(data []byte) (string, error)` | `ChatXdkUtilities.bytesToHex(byte[])` | `ChatXdkUtilities.BytesToHex(ReadOnlySpan<byte>)` | `ChatXdk.bytes_to_hex(data)` → `String` | `ChatXdkUtilities::bytesToHex(string)` → `string` |
| 45 | **hex_to_bytes** | `(&str) → Option<Vec<u8>>` | `hexToBytes(string) → Uint8Array?` | `hex_to_bytes(str) → bytes?` | `HexToBytes(hex string) ([]byte, error)` | `ChatXdkUtilities.hexToBytes(String)` | `ChatXdkUtilities.HexToBytes(string)` | `ChatXdk.hex_to_bytes(hex)` → binary `String` | `ChatXdkUtilities::hexToBytes(string)` → binary `string` |
| 46 | **detect_mime_type** | `(&[u8]) → Option<&str>` | `detectMimeType(Uint8Array) → string?` | `detect_mime_type(bytes) → str?` | `DetectMimeType(data []byte) (mime string, err error)` — empty string if unknown | `ChatXdkUtilities.detectMimeType(byte[])` → `String` or `null` | `ChatXdkUtilities.DetectMimeType(ReadOnlySpan<byte>)` → `string?` | `ChatXdk.detect_mime_type(data)` → `String` or `nil` | `ChatXdkUtilities::detectMimeType(string)` → `?string` |
| 47 | **detect_image_dimensions** | `(&[u8]) → Option<ImageDimensions>` | `detectImageDimensions(Uint8Array) → {width, height}?` | `detect_image_dimensions(bytes) → (w, h)?` | `DetectImageDimensions(data []byte) (*ImageDimensions, error)` — nil if unknown | `ChatXdkUtilities.detectImageDimensions(byte[])` → `ImageDimensions` or `null` | `ChatXdkUtilities.DetectImageDimensions(ReadOnlySpan<byte>)` → `ImageDimensions?` | `ChatXdk.detect_image_dimensions(data)` → `ImageDimensions` or `nil` | `ChatXdkUtilities::detectImageDimensions(string)` → `?ImageDimensions` |
| 48 | **encrypted_file_size** | `(plaintext_size: u64) → Option<u64>` | `encryptedFileSize(plaintextSize: number) → number` | `encrypted_file_size(plaintext_size: int) → int` | `EncryptedFileSize(plaintextSize uint64) (uint64, error)` | `ChatXdkUtilities.encryptedFileSize(long)` → `long` | `ChatXdkUtilities.EncryptedFileSize(ulong)` → `ulong` | `ChatXdk.encrypted_file_size(plaintext_size)` → `Integer` | `ChatXdkUtilities::encryptedFileSize(int)` → `int` |
| 49 | **utf8_byte_offset_to_utf16** | `(&str, usize) → Option<i32>` | — (native UTF-16) | `utf8_byte_offset_to_utf16(str, int) → int` | `UTF8ByteOffsetToUTF16(text string, byteOffset int) (int, error)` | — (native UTF-16) | — (native UTF-16) | `ChatXdk.utf8_byte_offset_to_utf16(text, byte_offset)` → `Integer` | `ChatXdkUtilities::utf8ByteOffsetToUtf16(string, int)` → `int` |
| 50 | **code_point_offset_to_utf16** | `(&str, usize) → Option<i32>` | — (native UTF-16) | `code_point_offset_to_utf16(str, int) → int` | `CodePointOffsetToUTF16(text string, codePointOffset int) (int, error)` | — (native UTF-16) | — (native UTF-16) | `ChatXdk.code_point_offset_to_utf16(text, code_point_offset)` → `Integer` | `ChatXdkUtilities::codePointOffsetToUtf16(string, int)` → `int` |

`encrypted_file_size` returns the exact byte length that `encrypt_file` or
`file_encryptor` will produce, without encrypting or requiring a key:
`24 + plaintext_size + 17 × ceil(plaintext_size / 1024)` for non-empty input,
and `24` for empty input. Use it for the upload's `total_bytes`, which the
upload needs before the file is encrypted.

`utf8_byte_offset_to_utf16` and `code_point_offset_to_utf16` convert a UTF-8
byte offset or Unicode code-point offset in `text` into the UTF-16 code-unit
offset expected by message entities. JavaScript, Java/Kotlin, and .NET
strings already index in UTF-16 code units, so those bindings do not need a
conversion helper. On an out-of-range offset or a UTF-8 byte offset that splits
a character, Rust returns `None` while Python, Go, Ruby, and PHP fail with an
invalid-input error.

**Failure modes differ by binding.** On undecodable input,
`base64_to_bytes` / `hex_to_bytes` return `None` (Rust `Option`), `undefined`
(JS), and `None` (Python), while Go returns a non-nil `error`, Ruby raises
`ChatXdk::Error`, and .NET/JVM/PHP throw `ChatXdkException` (`"Invalid base64"`
/ `"Invalid hex"`). For an unrecognized file type, `detect_mime_type` returns
`None`/`undefined`/`null`/`nil` in Rust/JS/Python/.NET/JVM/Ruby/PHP, but Go
returns `("", nil)` — an empty string with no error. Match on the failure
convention of the binding you are using when porting code.

```typescript
// JS/TS example
import { bytesToBase64, detectMimeType, detectImageDimensions } from '@xdevplatform/chat-xdk';

const b64 = bytesToBase64(new Uint8Array([1, 2, 3]));  // "AQID"
const mime = detectMimeType(imageBytes);               // "image/png"
const dims = detectImageDimensions(imageBytes);        // { width: 1024, height: 768 }
```

```python
# Python example
from chat_xdk import bytes_to_base64, detect_mime_type, detect_image_dimensions

b64 = bytes_to_base64(b"\x01\x02\x03")  # "AQID"
mime = detect_mime_type(image_bytes)     # "image/png"
dims = detect_image_dimensions(image_bytes)  # (1024, 768)
```

```go
// Go example (package chatxdk)
import "github.com/xdevplatform/chat-xdk/go/chatxdk"

b64, _ := chatxdk.BytesToBase64([]byte{1, 2, 3}) // "AQID"
mime, _ := chatxdk.DetectMimeType(imageBytes)   // "image/png" or "" if unknown
dims, _ := chatxdk.DetectImageDimensions(imageBytes) // non-nil *ImageDimensions or nil
```

```java
// JVM — static helpers on ChatXdkUtilities
import com.x.chatxdk.ChatXdkUtilities;
import com.x.chatxdk.Types.ImageDimensions;

String b64 = ChatXdkUtilities.bytesToBase64(new byte[] { 1, 2, 3 }); // "AQID"
String mime = ChatXdkUtilities.detectMimeType(imageBytes);           // "image/png" or null
ImageDimensions dims = ChatXdkUtilities.detectImageDimensions(imageBytes);
```

```csharp
// .NET — static helpers on ChatXdkUtilities
using ChatXdk;

string b64 = ChatXdkUtilities.BytesToBase64(new byte[] { 1, 2, 3 }); // "AQID"
string? mime = ChatXdkUtilities.DetectMimeType(imageBytes);          // "image/png" or null
ImageDimensions? dims = ChatXdkUtilities.DetectImageDimensions(imageBytes);
```

```rust
// Rust
use chat_xdk_core::utils::{bytes_to_base64, detect_image_dimensions, detect_mime_type};

let b64 = bytes_to_base64(&[1, 2, 3]);                // "AQID"
let mime = detect_mime_type(&image_bytes);            // Some("image/png")
let dims = detect_image_dimensions(&image_bytes);     // Some(ImageDimensions { width, height })
```

```ruby
# Ruby — module helpers on ChatXdk
b64 = ChatXdk.bytes_to_base64("\x01\x02\x03")        # "AQID"
mime = ChatXdk.detect_mime_type(image_bytes)         # "image/png" or nil
dims = ChatXdk.detect_image_dimensions(image_bytes)  # ChatXdk::ImageDimensions or nil
```

```php
// PHP — static helpers on ChatXdkUtilities
use XDevPlatform\ChatXdk\ChatXdkUtilities;

$b64 = ChatXdkUtilities::bytesToBase64("\x01\x02\x03"); // "AQID"
$mime = ChatXdkUtilities::detectMimeType($imageBytes); // "image/png" or null
$dims = ChatXdkUtilities::detectImageDimensions($imageBytes);
```

**Supported MIME types**: PNG, JPEG, GIF, WebP, BMP, TIFF, ICO, HEIC, AVIF, MP4, WebM, AVI, MOV, PDF, ZIP, MP3, WAV, OGG, FLAC.

**Supported image dimensions**: PNG, JPEG, GIF, WebP, BMP.

### Errors

Every failure has a kind, which the SDK core assigns and every binding
reports with the same name in its own idiom:

| Kind | Rust `ErrorKind` | Python exception | Ruby exception (`ChatXdk::*`) | PHP exception (`XDevPlatform\ChatXdk\*`) | JS `ChatXdkError.kind` | Go `chatxdk.ErrorKind` | .NET `ChatXdkErrorKind` / JVM `ChatXdkException.Kind` | C ABI `kind` |
|---|---|---|---|---|---|---|---|---|
| A parameter is missing or invalid; the message names it | `InvalidInput` | `InvalidInputError` | `InvalidInputError` (`:invalid_input`) | `InvalidInputException` (`ErrorKind::InvalidInput`) | `invalidInput` | `ErrorKindInvalidInput` | `InvalidInput` / `INVALID_INPUT` | `invalid_input` |
| A value was neither passed nor available from the chat's state, such as no keys loaded, no session identity or no Juicebox config | `InvalidState` | `InvalidStateError` | `InvalidStateError` (`:invalid_state`) | `InvalidStateException` (`ErrorKind::InvalidState`) | `invalidState` | `ErrorKindInvalidState` | `InvalidState` / `INVALID_STATE` | `invalid_state` |
| Event or other wire data is malformed | `Parse` | `ParseError` | `ParseError` (`:parse`) | `ParseException` (`ErrorKind::Parse`) | `parse` | `ErrorKindParse` | `Parse` / `PARSE` | `parse` |
| Ciphertext didn't decrypt, or no key for it was available | `Decryption` | `DecryptionError` | `DecryptionError` (`:decryption`) | `DecryptionException` (`ErrorKind::Decryption`) | `decryption` | `ErrorKindDecryption` | `Decryption` / `DECRYPTION` | `decryption` |
| A signature didn't verify, or couldn't be verified while unverified events are rejected | `Verification` | `VerificationError` | `VerificationError` (`:verification`) | `VerificationException` (`ErrorKind::Verification`) | `verification` | `ErrorKindVerification` | `Verification` / `VERIFICATION` | `verification` |
| Juicebox rejected the PIN | `InvalidPin` | `InvalidPinError` | `InvalidPinError` (`:invalid_pin`) | `InvalidPinException` (`ErrorKind::InvalidPin`) | `invalidPin` | `ErrorKindInvalidPin` | `InvalidPin` / `INVALID_PIN` | `invalid_pin` |
| Another Juicebox key-storage failure | `Juicebox` | `JuiceboxError` | `JuiceboxError` (`:juicebox`) | `JuiceboxException` (`ErrorKind::Juicebox`) | `juicebox` | `ErrorKindJuicebox` | `Juicebox` / `JUICEBOX` | `juicebox` |
| A failure inside the SDK | `Internal` | `ChatXdkError` | `Error` (`:internal`) | `ChatXdkException` (`ErrorKind::Internal`) | `internal` | `ErrorKindInternal` | `Internal` / `INTERNAL` | `internal` |

Rust returns an `SdkError`, whose `kind()` and `guesses_remaining()` report
the kind and, after a wrong PIN, the attempts left. Python raises the
exception of the kind, a `ChatXdkError` (itself a `ValueError`) with `kind`
and `guesses_remaining`; a missing argument or one of the wrong type raises
`TypeError`. JS throws a `ChatXdkError` (an `Error`) with `kind` and
`guessesRemaining`. Go returns a `*chatxdk.Error`, with `Kind`, `Message`
and `GuessesRemaining`, matched with `errors.As`. .NET, the JVM, and PHP throw
`ChatXdkException` (or its kind subclass in PHP), with `Kind` / `getKind()` and
`GuessesRemaining` / `getGuessesRemaining()`. Ruby raises a `ChatXdk::Error`
subclass (`ChatXdk::InvalidInputError`, etc.) with `kind` and
`guesses_remaining`. The C ABI's `FfiResult.error` is a JSON document,
`{"kind": "...", "message": "..."}`, with `"guesses_remaining"` after a
wrong PIN. The message is the same in every binding, apart from the JS
params check, which prefixes `Invalid <method> params:`. `decrypt_event`
reports a member removal's title or description re-encryption, which decrypt
drops, as `InvalidInput`.

---

## Quick Start

Each Quick Start stores the participants' signing keys itself, with
`set_signing_keys`. To have the chat fetch them instead, set a public-keys
hook: see [Public keys and the hook](#public-keys-and-the-hook). For a
server with many signed-in users, see [Many users, many
conversations](#many-users-many-conversations).

### JavaScript/WASM

First boot — `juicebox_config` is created by `POST /2/users/{id}/public_keys`,
so a brand-new user creates the chat without one:

```typescript
import { createChat } from '@xdevplatform/chat-xdk';

const chat = await createChat({
  getAuthToken: async (realmId) => await backend.getToken(realmId),
});
const payload = chat.generateKeypairs();
// … POST payload to /2/users/{id}/public_keys, GET juicebox_config back …
chat.updateConfig(configJson);
await chat.setup("2580");
```

Later sessions — the account is provisioned:

```typescript
import { createChat } from '@xdevplatform/chat-xdk';

const chat = await createChat({
  juiceboxConfig: configJson,
  getAuthToken: async (realmId) => await backend.getToken(realmId),
});
await chat.unlock("2580");

// ── Set the session once ──
// Identity (sender + signing-key version), signing keys for all
// participants, and the opt-in conversation-key cache.
chat.setIdentity({ userId: myUserId, signingKeyVersion: mySigningKeyVersion });
chat.setCacheKeys(true);
chat.setSigningKeys([
  { userId: "111", publicKeyVersion: "1", publicKey: "BASE64...", identityPublicKey: "BASE64...", identityPublicKeySignature: "BASE64..." },
  { userId: "222", publicKeyVersion: "1", publicKey: "BASE64...", identityPublicKey: "BASE64...", identityPublicKeySignature: "BASE64..." },
]);

// ── Initial load: use decryptEvents ──
// The SDK extracts conversation keys, matches signing keys automatically,
// and (with the cache on) retains the key of every key change that verified.
const result = chat.decryptEvents({ events: rawEvents });

for (const dm of result.events) {
  if (dm.event.type === "message") {
    console.log(dm.event.senderId, dm.event.content.text);
  }
}

// ── New event arrives (webhook / poll): use decryptEvent ──
// The empty key map and unset signing keys resolve from the key cache and
// the signing-key store.
const event = chat.decryptEvent({ eventB64: webhookEventB64 });
if (event.type === "message") {
  console.log(event.content.text);
}

// ── Send: identity and conversation key resolve from the session ──
const payload = chat.encryptMessage({ conversationId: event.conversationId, text: "hi!" });
const reply = chat.encryptReply({
  conversationId: event.conversationId,
  text: "pong",
  replyToEvent: webhookEventB64, // preview derived + embedded for validation
});
const reaction = chat.encryptAddReaction({ emoji: "👍", targetEvent: webhookEventB64 });

// ── Metadata (group name, description) ──
const groupName = chat.decrypt(conversation.groupName, convKey);

// ── Files (whole file): the message's event, its key map, the media hash key ──
const keys = result.conversationKeys.keys;
const mediaHashKey = event.mediaHashes[0].mediaHashKey;
const decrypted: Uint8Array = chat.decryptFile({
  encrypted: encryptedBytes,
  eventB64: webhookEventB64,
  conversationKeys: keys,
  mediaHashKey,
});

// ── Files (incremental, for large files) ──
// Decrypt chunk-by-chunk as bytes arrive, e.g. from a fetch() body stream,
// without holding the whole file in memory.
const dec = chat.fileDecryptor({ eventB64: webhookEventB64, conversationKeys: keys, mediaHashKey });
const reader = response.body.getReader();
const parts: Uint8Array[] = [];
for (;;) {
  const { done, value } = await reader.read();
  if (done) break;
  parts.push(dec.push(value));
}
// finish() consumes and frees the decryptor (do not call free() after it);
// it throws if the file was truncated.
parts.push(dec.finish());

// ── Send a file: build the message first, then encrypt the file from it ──
// newMediaHashKey is the media_hash_key that POST /2/chat/media/upload/initialize
// returns for { conversation_id, total_bytes: encryptedFileSize(photo.length) }.
const photoMessage = chat.encryptMessage({
  conversationId: event.conversationId,
  text: "a photo",
  attachments: [{ attachment_type: "media", media_hash_key: newMediaHashKey, width, height, filesize_bytes: encryptedFileSize(photo.length), filename: "photo.jpg", media_type: 1 }],
});
const encryptedPhoto = chat.encryptFile({
  file: photo,
  eventB64: photoMessage.eventB64,
  mediaHashKey: newMediaHashKey,
});
// … upload encryptedPhoto (POST /2/chat/media/upload/{session_id}/append, then
// /finalize), then send photoMessage (POST /2/chat/conversations/{id}/messages) …
```

A Node server that keeps its keys in its own secret store, such as a webhook
handler, uses `@xdevplatform/chat-xdk-server`: export the keys once, then
load them in each process with no Juicebox call. Everything else is as
above:

```typescript
import { createChat } from '@xdevplatform/chat-xdk-server';

// Once: from a chat that holds the keys (unlocked, or generated and registered)
const keys = provisioned.exportKeys();
await secretStore.put("chat-keys", keys);
keys.fill(0);

// Each process (a Lambda cold start, a worker)
const chat = await createChat();
chat.importKeys({ keys: await secretStore.get("chat-keys"), signingKeyVersion: mySigningKeyVersion });
chat.setIdentity({ userId: myUserId, signingKeyVersion: mySigningKeyVersion });
```

### Python

```python
from chat_xdk import (
    Chat,
    DecryptEventParams,
    DecryptEventsParams,
    DecryptFileParams,
    EncryptFileParams,
    EncryptMessageParams,
    EncryptReactionParams,
    EncryptReplyParams,
    SetIdentityParams,
    encrypted_file_size,
)

chat = Chat(config_json)
chat.unlock("2580")

# ── Set the session once ──
chat.set_identity(SetIdentityParams(my_user_id, my_signing_key_version))
chat.set_cache_keys(True)
chat.set_signing_keys(signing_keys)  # all participants

# ── Initial load: use decrypt_events ──
result = chat.decrypt_events(DecryptEventsParams(raw_events))
for dm in result["events"]:
    if dm["event"]["type"] == "Message":
        print(dm["event"]["sender_id"], dm["event"]["content"]["text"])

# ── New event arrives: use decrypt_event ──
# The empty key map and unset signing keys resolve from the key cache and
# the signing-key store.
event = chat.decrypt_event(DecryptEventParams(event_b64))
if event["type"] == "Message":
    print(event["content"]["text"])

# ── Send: identity and conversation key resolve from the session ──
payload = chat.encrypt_message(EncryptMessageParams(event["conversation_id"], "hi!"))
reply = chat.encrypt_reply(EncryptReplyParams(event["conversation_id"], "pong", event_b64))
reaction = chat.encrypt_add_reaction(EncryptReactionParams(event_b64, "👍"))

# ── Metadata (group name, description) ──
group_name = chat.decrypt(conversation["group_name"], conv_key)

# ── Files: the message's event, its key map, the media hash key ──
keys = result["conversation_keys"]["keys"]
media_hash_key = event["media_hashes"][0]["media_hash_key"]
decrypted = chat.decrypt_file(DecryptFileParams(encrypted_bytes, event_b64, keys, media_hash_key))

# ── Send a file: build the message first, then encrypt the file from it ──
# new_media_hash_key is the media_hash_key that POST /2/chat/media/upload/initialize
# returns for {conversation_id, total_bytes: encrypted_file_size(len(photo))}.
photo_message = chat.encrypt_message(
    EncryptMessageParams(
        event["conversation_id"],
        "a photo",
        attachments=[{
            "attachment_type": "media",
            "media_hash_key": new_media_hash_key,
            "width": width,
            "height": height,
            "filesize_bytes": encrypted_file_size(len(photo)),
            "filename": "photo.jpg",
            "media_type": 1,
        }],
    )
)
encrypted_photo = chat.encrypt_file(
    EncryptFileParams(photo, photo_message.event_b64, new_media_hash_key)
)
# … upload encrypted_photo (POST /2/chat/media/upload/{session_id}/append, then
# /finalize), then send photo_message (POST /2/chat/conversations/{id}/messages) …
```

### Go

```go
import (
    "fmt"

    "github.com/xdevplatform/chat-xdk/go/chatxdk"
)

func main() {
    chat, err := chatxdk.NewWithJuiceboxConfig(juiceboxConfigJSON)
    if err != nil {
        panic(err)
    }
    defer chat.Close()

    _ = chat.Unlock([]byte("2580"))

    // ── Set the session once ──
    chat.SetIdentity(chatxdk.SetIdentityParams{UserID: myUserID, SigningKeyVersion: mySigningKeyVersion})
    chat.SetCacheKeys(true)
    _ = chat.SetSigningKeys(signingKeys) // all participants

    // ── Initial load: use DecryptEvents (unset SigningKeys = stored signing keys) ──
    result, err := chat.DecryptEvents(chatxdk.DecryptEventsParams{Events: rawEvents})
    if err != nil {
        panic(err)
    }
    for _, dm := range result.Events {
        if dm.Event.Type == "Message" {
            fmt.Println(dm.Event.AsMessage().Text())
        }
    }

    // ── New event arrives: use DecryptEvent ──
    // The empty key map and unset signing keys resolve from the key cache
    // and the signing-key store.
    event, err := chat.DecryptEvent(chatxdk.DecryptEventParams{EventB64: eventB64})
    if err != nil {
        panic(err)
    }
    msg := event.AsMessage() // nil unless event.Type == "Message"
    if msg != nil {
        fmt.Println(msg.Text())
    }

    // ── Send: identity and conversation key resolve from the session ──
    payload, err := chat.EncryptMessage(chatxdk.EncryptMessageParams{
        ConversationID: *msg.ConversationID,
        Text:           "hi!",
    })
    if err != nil {
        panic(err)
    }
    _ = payload
    reply, _ := chat.EncryptReply(chatxdk.EncryptReplyParams{
        ConversationID: *msg.ConversationID,
        Text:           "pong",
        ReplyToEvent:   eventB64, // preview derived + embedded for validation
    })
    _ = reply
    reaction, _ := chat.EncryptAddReaction(chatxdk.EncryptReactionParams{
        Emoji:       "👍",
        TargetEvent: eventB64,
    })
    _ = reaction

    // Raw 32-byte conversation key for the metadata call below,
    // e.g. from DecryptConversationKey or result.ConversationKeys.Keys.
    convKey := result.ConversationKeys.Keys[keyVersion]

    // ── Metadata (group name, description) ──
    groupName, err := chat.Decrypt(conversationGroupNameB64, convKey)
    _ = groupName

    // ── Files: the message's event, its key map, the media hash key ──
    // Raw bytes in, raw bytes out.
    decrypted, err := chat.DecryptFile(chatxdk.DecryptFileParams{
        Encrypted:        encryptedMedia,
        EventB64:         eventB64,
        ConversationKeys: result.ConversationKeys.Keys,
        MediaHashKey:     msg.MediaHashes[0].MediaHashKey,
    })
    _ = decrypted

    // ── Send a file: build the message first, then encrypt the file from it ──
    // newMediaHashKey is the media_hash_key that POST /2/chat/media/upload/initialize
    // returns for {conversation_id, total_bytes: size}.
    size, _ := chatxdk.EncryptedFileSize(uint64(len(photo)))
    mediaType := int32(1)
    photoMessage, err := chat.EncryptMessage(chatxdk.EncryptMessageParams{
        ConversationID: *msg.ConversationID,
        Text:           "a photo",
        Attachments: []chatxdk.AttachmentDescriptor{{
            AttachmentType: "media",
            MediaHashKey:   newMediaHashKey,
            Width:          width,
            Height:         height,
            FilesizeBytes:  int64(size),
            Filename:       "photo.jpg",
            MediaType:      &mediaType,
        }},
    })
    if err != nil {
        panic(err)
    }
    encryptedPhoto, err := chat.EncryptFile(chatxdk.EncryptFileParams{
        File:         photo,
        EventB64:     photoMessage.EventB64,
        MediaHashKey: newMediaHashKey,
    })
    // … upload encryptedPhoto (POST /2/chat/media/upload/{session_id}/append, then
    // /finalize), then send photoMessage (POST /2/chat/conversations/{id}/messages) …
    _ = encryptedPhoto
}
```

### Rust

```rust
use std::collections::HashMap;

use chat_xdk_core::keys::juicebox::JuiceboxConfig;
use chat_xdk_core::{
    AttachmentDescriptor, Chat, DecryptEventParams, DecryptEventsParams, DecryptFileParams,
    EncryptFileParams, EncryptMessageParams, EncryptReactionParams, EncryptReplyParams, Event,
    SetIdentityParams,
};

let config = JuiceboxConfig::from_x_api_json(&config_json)?;
let chat = Chat::new(config);
chat.unlock(b"2580").await?;

// ── Set the session once ──
chat.set_identity(&SetIdentityParams::new(my_user_id, my_signing_key_version))?;
chat.set_cache_keys(true);
chat.set_signing_keys(&signing_keys); // all participants

// ── Initial load: use decrypt_events (unset signing keys = stored signing keys) ──
let result = chat.decrypt_events(&DecryptEventsParams::new(raw_events));
for dm in &result.events {
    if let Event::Message(msg) = &dm.event {
        println!("{}: {}", msg.meta.sender_id.as_deref().unwrap_or("?"), msg.text().unwrap_or(""));
    }
}

// ── New event arrives: use decrypt_event ──
// The empty key map and unset signing keys resolve from the key cache and
// the signing-key store.
let event = chat.decrypt_event(&DecryptEventParams::new(event_b64, HashMap::new()))?;

// ── Send: identity and conversation key resolve from the session ──
let payload = chat.encrypt_message(&EncryptMessageParams::new(conversation_id, "hi!"))?;
let reply = chat.encrypt_reply(&EncryptReplyParams::new(conversation_id, "pong", event_b64))?;
let reaction = chat.encrypt_add_reaction(&EncryptReactionParams::new(event_b64, "👍"))?;

// ── Metadata (group name, description) ──
let group_name = chat.decrypt(&conversation.group_name, &conv_key)?;

// ── Files: the message's event, its key map, the media hash key ──
// (`media_hash_key` from the decrypted message's `media_hashes`)
let keys = result.conversation_keys.keys.clone();
let decrypted = chat.decrypt_file(&DecryptFileParams::new(
    encrypted_bytes,
    event_b64,
    keys.clone(),
    media_hash_key,
))?;

// ── Send a file: build the message first, then encrypt the file from it ──
// `new_media_hash_key` is the `media_hash_key` that
// `POST /2/chat/media/upload/initialize` returns for
// `{conversation_id, total_bytes: size}`.
let size = chat_xdk_core::utils::encrypted_file_size(photo.len() as u64).unwrap();
let params = EncryptMessageParams::new(conversation_id, "a photo").with_attachments(vec![
    AttachmentDescriptor::Media {
        media_hash_key: new_media_hash_key.clone(),
        width,
        height,
        filesize_bytes: size as i64,
        filename: "photo.jpg".to_string(),
        media_type: Some(1),
        duration_millis: None,
        plaintext_sha256: None,
    },
]);
let photo_message = chat.encrypt_message(&params)?;
let encrypted_photo = chat.encrypt_file(&EncryptFileParams::new(
    photo,
    &photo_message.event_b64,
    new_media_hash_key,
))?;
// … upload encrypted_photo (POST /2/chat/media/upload/{session_id}/append, then
// /finalize), then send photo_message (POST /2/chat/conversations/{id}/messages) …
```

### .NET (C#)

Decrypted events are returned as `System.Text.Json.JsonElement` (snake_case property names in the JSON). Use `GetProperty` / `GetString` as in the examples below, or deserialize into your own models.

```csharp
using ChatXdk;

using var chat = new Chat(juiceboxConfigJson);
chat.Unlock(pin);

// Set the session once: identity, opt-in key cache, signing-key store.
chat.SetIdentity(new SetIdentityParams(myUserId, mySigningKeyVersion));
chat.SetCacheKeys(true);
chat.SetSigningKeys(signingKeys); // all participants

// Initial load — unset signing keys come from the store.
var result = chat.DecryptEvents(new DecryptEventsParams(rawEvents));
foreach (var dm in result.Events)
{
    if (dm.Event.GetProperty("type").GetString() == "Message")
        Console.WriteLine(dm.Event.GetProperty("content").GetProperty("text").GetString());
}

// Single event — the empty key map and unset signing keys resolve from the session stores.
var evt = chat.DecryptEvent(new DecryptEventParams(webhookB64, new Dictionary<string, byte[]>()));
var conversationId = evt.GetProperty("conversation_id").GetString()!;

// Send: identity and conversation key resolve from the session.
var payload = chat.EncryptMessage(new EncryptMessageParams(conversationId, "hi!"));
// Preview derived from + embedded raw event for validation.
var reply = chat.EncryptReply(new EncryptReplyParams(conversationId, "pong", webhookB64));
var reaction = chat.EncryptAddReaction(new EncryptReactionParams(webhookB64, "👍"));

var groupName = chat.Decrypt(conversationGroupNameB64, convKeyBytes);

// Files: the message's event, its key map, the media hash key.
var keys = result.ConversationKeys.Keys;
var mediaHashKey = evt.GetProperty("media_hashes")[0].GetProperty("media_hash_key").GetString()!;
var mediaPlain = chat.DecryptFile(
    new DecryptFileParams(encryptedMediaBytes, webhookB64, keys, mediaHashKey));

// Send a file: build the message first, then encrypt the file from it.
// newMediaHashKey is the media_hash_key that POST /2/chat/media/upload/initialize
// returns for { conversation_id, total_bytes = size }.
var size = ChatXdkUtilities.EncryptedFileSize((ulong)photo.Length);
var photoMessage = chat.EncryptMessage(new EncryptMessageParams(conversationId, "a photo")
{
    Attachments = new[]
    {
        AttachmentDescriptor.Media(newMediaHashKey, width, height, (long)size, "photo.jpg", 1),
    },
});
var encryptedPhoto = chat.EncryptFile(
    new EncryptFileParams(photo, photoMessage.EventB64, newMediaHashKey));
// … upload encryptedPhoto (POST /2/chat/media/upload/{session_id}/append, then
// /finalize), then send photoMessage (POST /2/chat/conversations/{id}/messages) …
```

```bash
make dotnet-build
make dotnet-test
```

Stateless helpers: `ChatXdkUtilities.BytesToBase64`, `DetectMimeType`, etc. (`crates/dotnet/README.md`).

### JVM

`com.x:chatxdk` (`com.x.chatxdk` package; published to Maven Central and mirrored at `https://maven.x.com`, see [`crates/jvm/README.md`](../crates/jvm/README.md#installation)) — same native `chat_xdk_ffi` cdylib as .NET, via JNA. Use **`try-with-resources`** on `Chat` (implements `AutoCloseable`). Stateless helpers live on **`ChatXdkUtilities`**.

```java
import com.fasterxml.jackson.databind.JsonNode;
import com.x.chatxdk.*;
import com.x.chatxdk.Types.*;

import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Map;

try (Chat chat = new Chat(juiceboxConfigJson)) {
    chat.unlock("2580".getBytes(StandardCharsets.UTF_8));

    // Set the session once: identity, opt-in key cache, signing-key store.
    chat.setIdentity(new SetIdentityParams(myUserId, mySigningKeyVersion));
    chat.setCacheKeys(true);
    chat.setSigningKeys(signingKeys); // all participants

    // Initial load — unset (null) signing keys fall back to the store
    DecryptEventsResult batch = chat.decryptEvents(new DecryptEventsParams(rawEvents));
    for (DecryptedEvent dm : batch.events) {
        JsonNode evt = dm.event;
        if (evt != null && "Message".equals(evt.path("type").asText())) {
            String text = evt.path("content").path("text").asText();
            // …
        }
    }

    // Single event — the empty key map and unset signing keys resolve from the session stores
    JsonNode event = chat.decryptEvent(new DecryptEventParams(eventB64, Collections.emptyMap()));
    String conversationId = event.path("conversation_id").asText();

    // Send: identity and conversation key resolve from the session
    SendPayload payload =
            chat.encryptMessage(new EncryptMessageParams(conversationId, "hi!"));
    // Preview derived from + embedded raw event for validation.
    SendPayload reply =
            chat.encryptReply(new EncryptReplyParams(conversationId, "pong", eventB64));
    SendPayload reaction =
            chat.encryptAddReaction(new EncryptReactionParams(eventB64, "👍"));

    // Files: the message's event, its key map, the media hash key
    Map<String, byte[]> keys = batch.conversationKeys.keys;
    String mediaHashKey = event.path("media_hashes").path(0).path("media_hash_key").asText();
    byte[] media = chat.decryptFile(
            new DecryptFileParams(encryptedMediaBytes, eventB64, keys, mediaHashKey));

    // Send a file: build the message first, then encrypt the file from it.
    // newMediaHashKey is the media_hash_key that POST /2/chat/media/upload/initialize
    // returns for {conversation_id, total_bytes: size}.
    long size = ChatXdkUtilities.encryptedFileSize(photo.length);
    EncryptMessageParams photoParams = new EncryptMessageParams(conversationId, "a photo");
    photoParams.attachments = Collections.singletonList(
            AttachmentDescriptor.media(newMediaHashKey, width, height, size, "photo.jpg", 1, null));
    SendPayload photoMessage = chat.encryptMessage(photoParams);
    byte[] encryptedPhoto = chat.encryptFile(
            new EncryptFileParams(photo, photoMessage.eventB64, newMediaHashKey));
    // … upload encryptedPhoto (POST /2/chat/media/upload/{session_id}/append, then
    // /finalize), then send photoMessage (POST /2/chat/conversations/{id}/messages) …
}
```

```bash
# From repo root (see crates/jvm/README.md)
make jvm-test
```

### Ruby

`chat_xdk` (`ChatXdk` module — [`crates/ruby/README.md`](../crates/ruby/README.md)) — Ruby 3.0+ Ruby FFI over the same `chat_xdk_ffi` shared library. Always call `chat.close` (or use `ChatXdk::Chat.open { |chat| ... }`) to release native resources and wipe keys from memory. Stateless helpers live on the **`ChatXdk`** module.

```ruby
require "chat_xdk"

ChatXdk::Chat.open(juicebox_config_json) do |chat|
  chat.unlock("2580")

  # Set the session once: identity, opt-in key cache, signing-key store.
  chat.set_identity(ChatXdk::SetIdentityParams.new(user_id: my_user_id, signing_key_version: my_signing_key_version))
  chat.set_cache_keys(true)
  chat.set_signing_keys(signing_keys) # all participants

  # Initial load — omitted signing_keys fall back to the store
  batch = chat.decrypt_events(ChatXdk::DecryptEventsParams.new(events: raw_events))
  batch.events.each do |dm|
    puts dm.event["content"]["text"] if dm.event["type"] == "Message"
  end

  # Single event — omitted conversation_keys and signing_keys resolve from session stores
  event = chat.decrypt_event(ChatXdk::DecryptEventParams.new(event_b64: event_b64))
  conversation_id = event["conversation_id"]

  # Send: identity and conversation key resolve from the session
  payload = chat.encrypt_message(ChatXdk::EncryptMessageParams.new(conversation_id: conversation_id, text: "hi!"))
  reply = chat.encrypt_reply(
    ChatXdk::EncryptReplyParams.new(conversation_id: conversation_id, text: "pong", reply_to_event: event_b64)
  )
  reaction = chat.encrypt_add_reaction(ChatXdk::EncryptReactionParams.new(emoji: "👍", target_event: event_b64))

  # Files: decrypt from event + key map + media hash key
  media_hash_key = event["media_hashes"][0]["media_hash_key"]
  media = chat.decrypt_file(
    ChatXdk::DecryptFileParams.new(
      encrypted: encrypted_media_bytes,
      event_b64: event_b64,
      media_hash_key: media_hash_key,
      conversation_keys: batch.conversation_keys.keys
    )
  )

  # Send a file: build the message first, then encrypt the file from it
  size = ChatXdk.encrypted_file_size(photo.bytesize)
  photo_message = chat.encrypt_message(
    ChatXdk::EncryptMessageParams.new(
      conversation_id: conversation_id,
      text: "a photo",
      attachments: [
        ChatXdk::AttachmentDescriptor.media(
          media_hash_key: new_media_hash_key,
          width: width,
          height: height,
          filesize_bytes: size,
          filename: "photo.jpg",
          media_type: 1
        )
      ]
    )
  )
  encrypted_photo = chat.encrypt_file(
    ChatXdk::EncryptFileParams.new(file: photo, event_b64: photo_message.event_b64, media_hash_key: new_media_hash_key)
  )
end
```

```bash
# From repo root (see crates/ruby/README.md)
make ruby-test
```

### PHP

`xdevplatform/chat-xdk` (`XDevPlatform\ChatXdk` namespace — [`crates/php/README.md`](../crates/php/README.md)) — PHP 8.1+ `ext-ffi` over the same `chat_xdk_ffi` shared library. Always call `$chat->close()` (typically in `finally`) to release native resources and wipe keys from memory. For PHP-FPM under the default `ffi.enable=preload`, preload `vendor/xdevplatform/chat-xdk/crates/php/preload.php` via `opcache.preload`. Stateless helpers live on **`ChatXdkUtilities`**.

```php
<?php

use XDevPlatform\ChatXdk\AttachmentDescriptor;
use XDevPlatform\ChatXdk\Chat;
use XDevPlatform\ChatXdk\ChatXdkUtilities;
use XDevPlatform\ChatXdk\DecryptEventParams;
use XDevPlatform\ChatXdk\DecryptEventsParams;
use XDevPlatform\ChatXdk\DecryptFileParams;
use XDevPlatform\ChatXdk\EncryptFileParams;
use XDevPlatform\ChatXdk\EncryptMessageParams;
use XDevPlatform\ChatXdk\EncryptReactionParams;
use XDevPlatform\ChatXdk\EncryptReplyParams;
use XDevPlatform\ChatXdk\SetIdentityParams;

$chat = new Chat($juiceboxConfigJson);
try {
    $chat->unlock('2580');

    // Set the session once: identity, opt-in key cache, signing-key store.
    $chat->setIdentity(new SetIdentityParams($myUserId, $mySigningKeyVersion));
    $chat->setCacheKeys(true);
    $chat->setSigningKeys($signingKeys); // all participants

    // Initial load — omitted signingKeys fall back to the store
    $batch = $chat->decryptEvents(new DecryptEventsParams($rawEvents));
    foreach ($batch->events as $dm) {
        if (($dm->event['type'] ?? null) === 'Message') {
            $text = $dm->event['content']['text'] ?? '';
        }
    }

    // Single event — omitted conversationKeys and signingKeys resolve from session stores
    $event = $chat->decryptEvent(new DecryptEventParams($eventB64));
    $conversationId = $event['conversation_id'];

    // Send: identity and conversation key resolve from the session
    $payload = $chat->encryptMessage(new EncryptMessageParams($conversationId, 'hi!'));
    $reply = $chat->encryptReply(new EncryptReplyParams($conversationId, 'pong', replyToEvent: $eventB64));
    $reaction = $chat->encryptAddReaction(new EncryptReactionParams('👍', targetEvent: $eventB64));

    // Files: decrypt from event + key map + media hash key
    $mediaHashKey = $event['media_hashes'][0]['media_hash_key'];
    $media = $chat->decryptFile(new DecryptFileParams(
        encrypted: $encryptedMediaBytes,
        eventB64: $eventB64,
        mediaHashKey: $mediaHashKey,
        conversationKeys: $batch->conversationKeys->keys,
    ));

    // Send a file: build the message first, then encrypt the file from it
    $size = ChatXdkUtilities::encryptedFileSize(strlen($photo));
    $photoMessage = $chat->encryptMessage(new EncryptMessageParams(
        conversationId: $conversationId,
        text: 'a photo',
        attachments: [
            AttachmentDescriptor::media($newMediaHashKey, $width, $height, $size, 'photo.jpg', mediaType: 1),
        ],
    ));
    $encryptedPhoto = $chat->encryptFile(new EncryptFileParams(
        file: $photo,
        eventB64: $photoMessage->eventB64,
        mediaHashKey: $newMediaHashKey,
    ));
} finally {
    $chat->close();
}
```

```bash
# From repo root (see crates/php/README.md)
make php-test
```

---

## Types

### PublicKeys

Returned by `setup()` and `get_public_keys()`.

```typescript
interface PublicKeys {
  identity: string;  // Base64-encoded identity public key (P-256 SEC1)
  signing: string;   // Base64-encoded signing public key (P-256 SEC1)
}
```

```python
# Python — same fields: .identity, .signing
```

### PublicKeyRegistrationPayload

Returned by `generate_keypairs()`. POST this to the X API, then call
`set_identity` with the `public_key_version` the response returns.

```typescript
// JS/WASM — camelCase. Non-JS bindings (Rust/Python/Go/.NET/JVM/Ruby/PHP) use the
// snake_case wire names (public_key, identity_public_key_signature, …).
interface PublicKeyRegistrationPayload {
  publicKey: {
    identityPublicKeySignature: string;   // Raw r||s ECDSA signature
    publicKey: string;                    // Base64 SPKI-encoded identity key
    publicKeyFingerprint?: string;        // URL-safe base64 SHA-256 of SPKI key
    registrationMethod: string;           // "CustomPin"
    signingPublicKey: string;             // Base64 SPKI-encoded signing key
    signingPublicKeySignature?: string;
  };
}
```

The `publicKeyFingerprint` (`public_key_fingerprint` on non-JS bindings) is `URL_SAFE_NO_PAD(SHA-256(SPKI_bytes))` — a 43-character string users can compare out-of-band to verify key authenticity. Also available via `get_public_key_fingerprint()` at any time after keys are loaded.

### Event

Returned by `decrypt_event()` and `decrypt_events()`. Uses `type` field to distinguish variants.

> **Casing differs by platform:**
> - **JS/WASM**: camelCase types and fields — `"message"`, `senderId`
> - **Python / Ruby / PHP**: PascalCase types, snake_case fields — `"Message"`, `sender_id`
> - **Go**: typed structs with PascalCase `Type` (`"Message"`, `"KeyChange"`, …) unmarshaled from snake_case JSON
> - **.NET** (`JsonElement` from `DecryptEvent` / `DecryptEvents`): same JSON as Go/Rust FFI — PascalCase `type` strings (`"Message"`, `"KeyChange"`, …) and snake_case field names (`sender_id`, `conversation_id`, …).
> - **JVM**: Native JSON from `decryptEvent` / `DecryptEventsResult` uses **snake_case** fields (e.g. `"Message"`, `sender_id`) — inspect with Jackson `JsonNode` or bind to POJOs with `@JsonProperty` if you prefer camelCase in your code.
>
> ⚠️ **JS is the only binding that camelCases enum discriminator *values***,
> not just field names: `type: 'message' | 'keyChange' | …`,
> `contentType: 'text' | 'reactionRemoved' | …`,
> `attachmentType: 'unifiedCard'`, failure `'internalError'`. Every other
> binding uses PascalCase values (`"Message"`, `"KeyChange"`, `"Text"`,
> `"UnifiedCard"`, `"InternalError"`). **Porting warning:** code that
> switches on these strings must be re-cased when moved to or from JS —
> a comparison like `event.type === "Message"` silently never matches in JS.

```typescript
// JS/WASM — all camelCase
interface Event {
  type: 'message' | 'keyChange' | 'groupChange' |
        'messageDeleted' | 'conversationDeleted' |
        'typing' | 'readReceipt' | 'markedUnread' |
        'failure' | 'settingsChange' | 'memberDeleted' | 'unknown';
  // Meta fields are flattened to top level:
  sequenceId?: string;
  id?: string;
  senderId?: string;
  conversationId?: string;
  createdAtMsec?: number;
  // Additional fields depend on type (see below)
}
```

```python
# Python — PascalCase types, snake_case fields
event["type"]            # "Message", "KeyChange", etc.
event["sequence_id"]     # str
event["sender_id"]       # str
event["conversation_id"] # str
event["created_at_msec"] # int
```

### Message

The payload when `type` is `"message"` (JS) / `"Message"` (Python).

```typescript
// JS/WASM
interface MessageEvent {
  type: 'message';
  sequenceId?: string;
  id?: string;
  senderId?: string;
  conversationId?: string;
  createdAtMsec?: number;
  content: MessageContent;
  conversationKeyVersion?: string; // null for unencrypted messages
  verified: boolean;            // always false for unencrypted messages
  shouldNotify?: boolean;
  ttlMsec?: number;
  attachments?: AttachmentInfo[];
  mediaHashes?: MediaHashReference[];
  replyPreviewValidation?: 'valid' | 'invalid';  // absent when no preview /
                                                 // preview embeds no raw event
}
```

```python
# Python
event["content"]       # dict
event["conversation_key_version"]   # str or None
event["verified"]      # bool
event["attachments"]   # list[dict]
event["media_hashes"]  # list[dict]
event["reply_preview_validation"]  # "Valid" or "Invalid"; absent when no
                                   # preview / preview embeds no raw event
```

**Reply preview validation**: when a decrypted message carries a reply
preview that embeds the raw signed original event, the SDK verifies that
event's signature, decrypts it, and compares the preview's claims against the
original; the outcome is reported in `reply_preview_validation`. The field's
values are `"Valid"`/`"Invalid"` in Rust/Python/Go/.NET/JVM/Ruby/PHP; the JS type layer
camelCases them to `'valid'`/`'invalid'`. It is **absent** when the message
carries no preview or the preview embeds no raw event. Treat `Invalid` (and
absent-on-a-preview) as an untrusted preview — render the claim only from the
validated original. The validation contract is specified in
[CRYPTO.md — Reply preview validation](CRYPTO.md#reply-preview-validation).

**Unencrypted messages**: When `conversationKeyVersion` is `null`, the message was delivered without encryption and carries no sender signature. Under the default reject-unverified policy, it is returned with `verified: false` when the conversation is not known to be encrypted or when it predates when the conversation became encrypted. Messages sent unencrypted after a conversation became encrypted are rejected by default; call `setRejectUnverified(false)` to read them, which turns off signature verification for all events (see [Verification policy](#verification-policy)). When returned, the `content` is parsed identically to encrypted messages.

### MessageContent

The `content` field of a Message. Uses `contentType` (JS) / `content_type` (Python) for discrimination.
The JS typings declare `MessageContent` as one permissive interface with
these fields optional; the shapes below show which fields each
`contentType` carries.

```typescript
// JS/WASM
type MessageContent =
  | { contentType: 'text';
      text: string;
      entities?: unknown[];
      attachments?: unknown[];
      replyingToPreview?: unknown;
      forwardedMessage?: unknown;
      sentFrom?: string | number;
      quickReply?: QuickReply;
      ctas?: CallToAction[];
    }
  | { contentType: 'reaction'; emoji: string; targetMessageSequenceId: string; targetAttachmentId?: string }
  | { contentType: 'reactionRemoved'; emoji: string; targetMessageSequenceId: string; targetAttachmentId?: string }
  | { contentType: 'edit'; targetMessageSequenceId: string; targetMessageId?: string; updatedText: string; entities?: RichTextEntity[] }
  | { contentType: 'markRead' }
  | { contentType: 'markUnread' }
  | { contentType: 'unknown'; typeId?: number };
```

Reactions and edits name the message they target by its `sequenceId`, as
`targetMessageSequenceId` (`target_message_sequence_id` in the other
bindings), the name `EncryptReactionParams` and `EncryptEditParams` take. A
v1 edit also carries the signed message id of the message it edits as
`targetMessageId` (`target_message_id`), the id apps deduplicate and anchor
on; a v0 edit doesn't carry it. An edit's replacement text is `updatedText`
(`updated_text`), as `EncryptEditParams` names it.

Rust's `MessageContent` is `#[non_exhaustive]`, and so is each variant with
named fields: give a `match` a wildcard arm and end a variant's pattern in
`..`, as in `MessageContent::Edit { updated_text, .. }`.

### SendPayload

Returned by `encrypt_message()` and all `encrypt_*()` methods. Prefer posting
`request_body` directly to
`POST /2/chat/conversations/{rest_conversation_id}/messages` (`requestBody` and
`restConversationId` in JS/Java/PHP, `RequestBody` and `RestConversationID` in Go,
`RequestBody` and `RestConversationId` in .NET, `request_body` and
`rest_conversation_id` in Rust/Python/Ruby). The individual fields
(`message_id`, `encoded_message_create_event`,
`encoded_message_event_signature`, `xdk_version`) remain available as well.

The SDK generates the `message_id` (a UUID) and embeds it in the signed
event: derived from its files for a v1 message with files (see
[Message Encryption](#message-encryption)), random otherwise. Send it as
the message's `message_id`, keep it to dedup and to anchor replies, and reuse
the same encrypted payload on retries so a message is never sent twice under
two ids.

`event_b64` is the outgoing message as a base64 event — what recipients
receive, without the fields the server adds on delivery. Pass it to
`encrypt_file` / `file_encryptor` to encrypt the message's files. It is not a
field of the send request.

`xdk_version` is the version of the SDK that built the payload.

```rust
// Rust
pub struct SendPayload {
    pub message_id: String,              // UUID, also embedded in the signed event
    pub event_b64: String,               // the outgoing message as a base64 event
    pub encoded_message_create_event: String,    // Base64-encoded Thrift MessageCreateEvent
    pub signature: String,                       // Base64-encoded ECDSA signature
    pub encoded_message_event_signature: String, // Base64-encoded Thrift MessageEventSignature
    pub signature_info: SignatureInfo,   // { public_key_version, signature_version: "7" (v0) or "10" (v1) }
    pub conversation_key_version: String,
    pub should_notify: bool,
    pub xdk_version: String,             // SDK version
    pub rest_conversation_id: String,    // dash-form conversation ID for the URL path
    pub request_body: serde_json::Value, // ready-to-POST snake_case JSON body
}

// Python (SendPayload class attributes)
// message_id: str
// event_b64: str
// encoded_message_create_event: str
// signature: str
// encoded_message_event_signature: str
// signature_info: SignatureInfo
// conversation_key_version: str
// should_notify: bool
// xdk_version: str
// rest_conversation_id: str
// request_body: dict[str, Any]
```

### EntityDescriptor (Rust, .NET, JVM, Ruby, PHP) / EntityTuple (Go, JS) / tuple (Python)

Describes a rich-text entity to embed in a message. Callers normally do not need to construct these manually: leaving `entities` (and `forwarded_entities` on forwards) unset auto-extracts emails, URLs, hashtags, mentions, and cashtags from the text, while passing an explicit list overrides extraction and passing an explicit empty list (`[]`, or non-nil `[]EntityTuple{}` in Go) sends no entities.

`start` and `end` are a non-empty half-open range `[start, end)` of UTF-16 code units into the text the entity indexes (a message's `text`, a forward's `forwarded_text`, or an edit's `updated_text`), so `0 <= start < end <=` the text's length in UTF-16 code units, and neither offset may split a UTF-16 surrogate pair. Offsets outside that range, empty ranges (`start >= end`), or offsets that split a surrogate pair fail the call with an invalid-input error naming them, in every binding (for example `Invalid entity offsets 3..8: end is past the end of the text, which is 7 UTF-16 code units` or `Invalid entity offsets 0..1: end (1) splits a UTF-16 surrogate pair`). A reply preview's `reply_to_entities` index the quoted message's text, which the preview may carry only the start of, so only their sign and order (`0 <= start < end`) are checked. JavaScript, Java/Kotlin, and .NET string indices (`indexOf` / `IndexOf`, `length` / `Length`) are UTF-16 code-unit offsets already; in Rust, Go, Python, Ruby, and PHP, use `utf8_byte_offset_to_utf16` (`UTF8ByteOffsetToUTF16` in Go, `ChatXdkUtilities::utf8ByteOffsetToUtf16` in PHP) to convert a UTF-8 byte offset or `code_point_offset_to_utf16` (`CodePointOffsetToUTF16` in Go, `ChatXdkUtilities::codePointOffsetToUtf16` in PHP) to convert a code-point index. Rust, .NET, JVM, Ruby, and PHP expose an `EntityDescriptor` struct/class, built from its start, end and type (`EntityDescriptor::new`, and the .NET, JVM, Ruby, and PHP constructors); Go and JS use an `EntityTuple` (`[start, end, type]`); Python takes plain `(start, end, entity_type)` tuples.

```rust
// Rust
pub struct EntityDescriptor {
    pub start: i32,          // First UTF-16 code unit of the entity (inclusive)
    pub end: i32,            // UTF-16 code unit after the entity's last one (exclusive)
    pub entity_type: String, // One of the types below, e.g. "url", "mention"
}
```

```rust
// Rust: build one with new(start, end, entity_type)
let entities = vec![EntityDescriptor::new(0, 23, "url"), EntityDescriptor::new(25, 30, "mention")];
```

```typescript
// JS: EntityTuple = [start, end, type]
const entities: EntityTuple[] = [[0, 23, 'url'], [25, 30, 'mention']];
```

```python
# Python: represented as a tuple (start: int, end: int, entity_type: str)
# Example: [(0, 23, "url"), (25, 30, "mention")]
```

Supported entity types:

| Type | Description |
|------|-------------|
| `"url"` | A URL in the message text |
| `"mention"` | An @mention in the message text |
| `"hashtag"` | A #hashtag in the message text |
| `"cashtag"` | A $cashtag in the message text |
| `"email"` | An email address in the message text |
| `"address"` | A physical address in the message text |
| `"phone_number"` | A phone number in the message text (the camelCase spelling `"phoneNumber"` is accepted too) |

Both the `"phone_number"` and `"phoneNumber"` spellings are accepted by
every binding (the conversion happens in core). Any other type, an empty one
included, fails the call with an invalid-input error naming it, in every
binding: `Invalid entity_type 'user_mention': pass url, mention, hashtag,
cashtag, email, address or phone_number`.

### AttachmentDescriptor (send side)

Describes an attachment to embed when encrypting a message
(`encrypt_message`/`encrypt_reply`). Lists mixing attachment types are
temporarily rejected on encrypt — only image/gif/video media may appear in
multiples (up to 10); everything else must be the sole attachment (see the
note under `encrypt_message` above). Unlike most types, the field names stay
**snake_case in every binding** — they mirror the wire protocol, so the same
object shape passes through JS, Python dicts, and the Go/JVM/.NET structs
(which add their own idiomatic casing on the struct fields but serialize to
the snake_case keys below).

```typescript
type AttachmentDescriptor =
  | { attachment_type: 'media'; media_hash_key: string; width: number; height: number; filesize_bytes: number; filename: string; media_type?: number; duration_millis?: number; plaintext_sha256?: string | null }
  | { attachment_type: 'url'; url: string; display_title?: string; banner_image?: UrlAttachmentImageDescriptor; favicon_image?: UrlAttachmentImageDescriptor }
  | { attachment_type: 'post'; rest_id?: string; post_url?: string };

interface UrlAttachmentImageDescriptor {
  media_hash_key: string;   // the media hash key the image's upload started with
  filesize_bytes: number;   // encrypted size: encryptedFileSize(image size)
  filename: string;         // receivers key their decrypted-file cache on it
  width?: number;
  height?: number;
}
```

`media_hash_key`, `filesize_bytes`, and `filename` are all **required**:
first-party clients share an ingest path that silently discards the whole
preview image when any of the three is missing on the wire, so an optional
field here would be an invisible no-banner failure for callers. For the same
reason a send fails with an invalid-input error when a media attachment or a
URL card image has an empty `media_hash_key` or `filename`, or a
`filesize_bytes` of 0 or less, such as `media_hash_key 'banner' has an empty
filename: pass the file's original name`. `width`/`height` are optional on
an image and currently ignored by receiving clients (emitted for wire
fidelity); a negative one, on an image or a media attachment, fails the same
way. So do a `url` attachment with an empty `url` (`a URL card's url is
empty: pass the link the card shows`) and a `post` attachment with neither
`rest_id` nor `post_url`.

**File hashes.** A `media` attachment's optional `plaintext_sha256` is the
base64 SHA-256 of the file's plaintext bytes, as X clients send it. The
message carries and signs it, and the message is built before its files are
encrypted, so hash the file yourself before you encrypt the message.
Recipients read it back as the decrypted attachment's `plaintext_sha256`
(`plaintextSha256` in JS) to check the file they decrypt. One that is not the
base64 of 32 bytes fails the send with an invalid-input error:
`media_hash_key 'photo' has plaintext_sha256 '…': pass the base64 SHA-256 of
the file's plaintext bytes (32 bytes)`.

```python
# Python
digest = base64.b64encode(hashlib.sha256(photo).digest()).decode()
attachment = {"attachment_type": "media", "media_hash_key": key, "width": 640, "height": 480,
              "filesize_bytes": encrypted_file_size(len(photo)), "filename": "photo.jpg",
              "media_type": 1, "plaintext_sha256": digest}
```

```go
// Go
sum := sha256.Sum256(photo)
hash := base64.StdEncoding.EncodeToString(sum[:])
attachment.PlaintextSHA256 = &hash
```

```java
// JVM
String hash = Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(photo));
AttachmentDescriptor.media(key, 640, 480, encryptedSize, "photo.jpg", 1, null, hash);
```

```csharp
// .NET
var hash = Convert.ToBase64String(SHA256.HashData(photo));
AttachmentDescriptor.Media(key, 640, 480, encryptedSize, "photo.jpg", 1, null, hash);
```

In Rust the field is `plaintext_sha256: Option<String>` on
`AttachmentDescriptor::Media`, and in JS `plaintext_sha256` on the
attachment object.

**URL cards ("clickable images").** A `url` attachment with only a `url`
renders as a bare link on some clients: clients only auto-fetch missing card
details for their *own* messages (an IP-leak guard), so previews for received
messages must be embedded by the sender. To make every client render a full
clickable preview card, hydrate the card yourself:

1. Fetch/render your preview image (e.g. the page's OpenGraph image).
2. Start its upload to the conversation's media store
   (`POST /2/chat/media/upload/initialize`, with `total_bytes` set to
   `encryptedFileSize` of the image's size) and keep the returned
   `media_hash_key`.
3. Reference it as `banner_image` (plus a `display_title`) on the `url`
   attachment, with the encrypted size as `filesize_bytes` and the image's
   `filename`, and encrypt the message.
4. Encrypt the image with `encryptFile`/`fileEncryptor` from the payload's
   `eventB64` and the image's `media_hash_key`, finish its upload
   (`append` → `finalize`), and send the message.

Receivers see the image hashes on the decrypted message (`AttachmentInfo`
`bannerImageMediaHashKey` and `media_hashes` entries with source
`"url_banner"`/`"url_favicon"`), download them, and pass the message's event,
key map and image hash key to `decryptFile` like any media attachment. Keep
banners small (a few hundred KB): clients honor data-usage thresholds when
deciding whether to auto-load media.

Rust, .NET, and JVM expose typed variants/factories
(`AttachmentDescriptor::Url { … }` with images built by
`UrlAttachmentImageDescriptor::new(media_hash_key, filesize_bytes, filename)`
and `with_dimensions(width, height)`, `AttachmentDescriptor.UrlCard(url,
displayTitle, bannerImage, faviconImage)` with images built by `new
UrlAttachmentImageDescriptor(mediaHashKey, filesizeBytes, filename)` and an
optional `{ Width, Height }` initializer, `Types.AttachmentDescriptor
.urlCard(url, displayTitle, bannerImage, faviconImage)` with images built by
`new UrlAttachmentImageDescriptor(mediaHashKey, filesizeBytes, filename)`
and settable `width` and `height`). A .NET or JVM `AttachmentDescriptor`
comes only from its `Media`/`media`, `UrlCard`/`urlCard` and `Post`/`post`
factories. Go uses the flat
`AttachmentDescriptor` struct with `BannerImage`/`FaviconImage` pointer
fields (`URLAttachmentImageDescriptor`); JS and Python pass the plain
object/dict shape above.

### QuickReply

The optional `quick_reply` of `EncryptMessageParams` / `EncryptReplyParams`,
and the `quick_reply` (`quickReply` in JS) of decrypted text content. A
**request** offers selectable options; a **response** reports the option the
user picked. Every binding uses one typed shape for both directions, so a
received value can be passed back to `encrypt_message` / `encrypt_reply`
unchanged. Omitting it sends no quick reply. A value with neither `request`
nor `response`, or with both, fails with an "Invalid quick reply" error.

| Type | Fields |
|------|--------|
| `QuickReply` | exactly one of `request: QuickReplyRequest`, `response: QuickReplyResponse` |
| `QuickReplyRequest` | `options: QuickReplyOptionsRequest` |
| `QuickReplyResponse` | `options: QuickReplyOptionsResponse` |
| `QuickReplyOptionsRequest` | `id?`, `options?: QuickReplyOption[]` |
| `QuickReplyOptionsResponse` | `request_id?`, `metadata?`, `selected_option_id?` |
| `QuickReplyOption` | `id?`, `label?`, `metadata?`, `description?` |

Each binding names these types the same way, in its own idiom:

| Binding | Shape | Field casing |
|---------|-------|--------------|
| Rust | `QuickReply::Request { request }` / `QuickReply::Response { response }` enum; the option structs build with `new()` and `with_*` (`QuickReplyOption::new().with_id("yes").with_label("Yes")`) | snake_case |
| JS/WASM | `{ request: QuickReplyRequest } \| { response: QuickReplyResponse }` union | camelCase (`requestId`, `selectedOptionId`) |
| Python | `QuickReply` `TypedDict` (and the nested `TypedDict`s), exported from `chat_xdk` | snake_case keys |
| Go | `*chatxdk.QuickReply` struct with `Request` / `Response` pointer fields; `TextContent.QuickReply` decodes into the same type | Go field names, snake_case JSON |
| .NET | `QuickReply` class with `Request` / `Response` properties; decrypted JSON deserializes with `JsonSerializer.Deserialize<QuickReply>` | PascalCase properties, snake_case JSON |
| JVM | `Types.QuickReply` with `request` / `response` fields and `QuickReply.request(...)` / `QuickReply.response(...)` factories; decrypted JSON converts with `ObjectMapper.treeToValue(node, QuickReply.class)` | camelCase fields, snake_case JSON |
| Ruby | `ChatXdk::QuickReply.request(...)` / `ChatXdk::QuickReply.response(...)` (`QuickReply.from_h(hash)`) | snake_case |
| PHP | `QuickReply::request(...)` / `QuickReply::response(...)` (`QuickReply::fromArray($arr)`) | camelCase properties, snake_case JSON |

```python
from chat_xdk import EncryptMessageParams, QuickReply, QuickReplyOption

# Ask a question with two options...
chat.encrypt_message(EncryptMessageParams(conversation_id, "Continue?", quick_reply=QuickReply(
    request={"options": {"id": "qr-1", "options": [
        QuickReplyOption(id="yes", label="Yes", metadata="m-yes"),
        QuickReplyOption(id="no", label="No", metadata="m-no"),
    ]}},
)))

# ...and answer it.
chat.encrypt_message(EncryptMessageParams(conversation_id, "Yes", quick_reply=QuickReply(
    response={"options": {
        "request_id": "qr-1", "metadata": "m-yes", "selected_option_id": "yes",
    }},
)))
```

```typescript
chat.encryptMessage({
  conversationId,
  text: 'Yes',
  quickReply: { response: { options: { requestId: 'qr-1', metadata: 'm-yes', selectedOptionId: 'yes' } } },
});
```

```go
str := func(s string) *string { return &s }
p := chatxdk.EncryptMessageParams{
    ConversationID: conversationID,
    Text:           "Yes",
    QuickReply: &chatxdk.QuickReply{Response: &chatxdk.QuickReplyResponse{
        Options: chatxdk.QuickReplyOptionsResponse{
            RequestID: str("qr-1"), Metadata: str("m-yes"), SelectedOptionID: str("yes"),
        },
    }},
}
```

```csharp
var p = new EncryptMessageParams(conversationId, "Yes")
{
    QuickReply = new QuickReply
    {
        Response = new QuickReplyResponse
        {
            Options = new QuickReplyOptionsResponse { RequestId = "qr-1", Metadata = "m-yes", SelectedOptionId = "yes" },
        },
    },
};
```

```java
QuickReplyOptionsResponse selected = new QuickReplyOptionsResponse();
selected.requestId = "qr-1";
selected.metadata = "m-yes";
selected.selectedOptionId = "yes";
EncryptMessageParams p = new EncryptMessageParams(conversationId, "Yes");
p.quickReply = QuickReply.response(selected);
```

```rust
let p = EncryptMessageParams::new(conversation_id, "Yes").with_quick_reply(
    QuickReply::Response {
        response: QuickReplyResponse::Options {
            options: QuickReplyOptionsResponse::new()
                .with_request_id("qr-1")
                .with_metadata("m-yes")
                .with_selected_option_id("yes"),
        },
    },
);
```

```ruby
p = ChatXdk::EncryptMessageParams.new(
  conversation_id: conversation_id,
  text: "Yes",
  quick_reply: ChatXdk::QuickReply.response(
    ChatXdk::QuickReplyOptionsResponse.new(request_id: "qr-1", metadata: "m-yes", selected_option_id: "yes")
  )
)
```

```php
$p = new EncryptMessageParams(
    conversationId: $conversationId,
    text: 'Yes',
    quickReply: QuickReply::response(new QuickReplyOptionsResponse(
        requestId: 'qr-1',
        metadata: 'm-yes',
        selectedOptionId: 'yes',
    )),
);
```

### CallToAction

The optional `ctas` of `EncryptMessageParams` / `EncryptReplyParams`, and the
`ctas` of decrypted text content. Each entry is a call-to-action button with a
display `label` and target `url`. Every binding uses one typed shape for both
directions, so received values can be passed back to `encrypt_message` /
`encrypt_reply` unchanged. Omitting `ctas` (or passing an empty list) sends no
buttons. An entry with an empty or missing `label` or `url` fails with an
"Invalid CTA" error (`InvalidInput`).

| Binding | Shape | Field casing |
|---------|-------|--------------|
| Rust | `CallToAction::new("Visit us", "https://example.com/")` (`label`, `url`) | snake_case |
| JS/WASM | `CallToAction` (`{ label, url }`) | camelCase |
| Python | `CallToAction` `TypedDict` (`{"label": ..., "url": ...}`), exported from `chat_xdk` | snake_case keys |
| Go | `chatxdk.CallToAction` (`Label`, `URL`); `TextContent.CTAs` decodes into `[]CallToAction` | Go field names, snake_case JSON |
| .NET | `CallToAction` (`Label`, `Url`); decrypted JSON deserializes with `JsonSerializer.Deserialize<List<CallToAction>>` | PascalCase properties, snake_case JSON |
| JVM | `Types.CallToAction` (`label`, `url`); decrypted JSON converts with `ObjectMapper.treeToValue(node, CallToAction[].class)` | camelCase fields, snake_case JSON |
| Ruby | `ChatXdk::CallToAction.new(label: ..., url: ...)` / `CallToAction.from_h(hash)` | snake_case keys |
| PHP | `new CallToAction(label: ..., url: ...)` / `CallToAction::fromArray($arr)` | camelCase properties, snake_case JSON |

```python
from chat_xdk import CallToAction, EncryptMessageParams

chat.encrypt_message(EncryptMessageParams(
    conversation_id,
    "Visit our help center",
    ctas=[CallToAction(label="Visit us", url="https://example.com/")],
))
```

```typescript
chat.encryptMessage({
  conversationId,
  text: 'Visit our help center',
  ctas: [{ label: 'Visit us', url: 'https://example.com/' }],
});
```

```rust
chat.encrypt_message(
    &EncryptMessageParams::new(conversation_id, "Visit our help center")
        .with_ctas(vec![CallToAction::new("Visit us", "https://example.com/")]),
)?;
```

```go
chat.EncryptMessage(chatxdk.EncryptMessageParams{
    ConversationID: conversationID,
    Text:           "Visit our help center",
    CTAs:           []chatxdk.CallToAction{{Label: "Visit us", URL: "https://example.com/"}},
})
```

```csharp
chat.EncryptMessage(new EncryptMessageParams(conversationId, "Visit our help center")
{
    Ctas = new[] { new CallToAction { Label = "Visit us", Url = "https://example.com/" } },
});
```

```java
EncryptMessageParams ctaParams = new EncryptMessageParams(conversationId, "Visit our help center");
ctaParams.ctas = Collections.singletonList(new CallToAction("Visit us", "https://example.com/"));
chat.encryptMessage(ctaParams);
```

```ruby
chat.encrypt_message(
  ChatXdk::EncryptMessageParams.new(
    conversation_id: conversation_id,
    text: "Visit our help center",
    ctas: [ChatXdk::CallToAction.new(label: "Visit us", url: "https://example.com/")]
  )
)
```

```php
$chat->encryptMessage(new EncryptMessageParams(
    conversationId: $conversationId,
    text: 'Visit our help center',
    ctas: [new CallToAction(label: 'Visit us', url: 'https://example.com/')],
));
```

### KeyChangeEvent

Payload when `type` is `"keyChange"` (JS) / `"KeyChange"` (Python).

```typescript
// JS/WASM
interface KeyChangeEvent {
  type: 'keyChange';
  // Flattened meta fields...
  conversationKeyVersion: string;
  verified: boolean;
  conversationParticipantKeys: ConversationParticipantKey[];
  connectedAppConversationKeys?: ConversationParticipantKey[];
}

// The same type a prepared change carries in conversationParticipantKeys.
interface ConversationParticipantKey {
  userId: string;
  encryptedConversationKey: string;
  publicKeyVersion: string;
}
```

### GroupChange

Payload when `type` is `"groupChange"` (JS) / `"GroupChange"` (Python).

```typescript
// JS/WASM
type GroupChange =
  | { changeType: 'created'; memberIds: string[]; adminIds: string[]; title?: GroupText | null; avatarUrl?: string | null; conversationKeyVersion?: string | null }
  | { changeType: 'titleChanged'; newTitle: GroupText }
  | { changeType: 'avatarChanged'; newAvatarUrl: string; conversationKeyVersion?: string | null }
  | { changeType: 'descriptionChanged'; newDescription: GroupText }
  | { changeType: 'adminsAdded'; adminIds: string[] }
  | { changeType: 'adminsRemoved'; adminIds: string[] }
  | { changeType: 'membersAdded'; memberIds: string[]; currentMemberIds: string[]; currentAdminIds: string[] }
  | { changeType: 'membersRemoved'; memberIds: string[] }
  | { changeType: 'inviteEnabled'; inviteUrl: string; expiresAtMsec?: number }
  | { changeType: 'inviteDisabled'; disabledBy?: string }
  | { changeType: 'joinRequested'; userId: string }
  | { changeType: 'joinRejected'; userIds: string[] }
  | { changeType: 'unknown' };
```

A group's title and description travel encrypted under the conversation key
the event names, and `decrypt_event` / `decrypt_events` return a `created`
change's `title`, a `titleChanged` change's `newTitle` and a
`descriptionChanged` change's `newDescription` as a
[`GroupText`](#grouptext). An avatar is a media URL, not encrypted: an
`avatarChanged` change's `newAvatarUrl`, and the `avatarUrl` another
client's create may carry, come back as the event carries them, with the
`conversationKeyVersion` the image is encrypted under. Download the image
and decrypt it with [`decrypt_file_with_key`](#files-media) under the key for
that version. A member removal's title and
description re-encryptions, marked `for_key_rotation`, never arrive as
`titleChanged` or `descriptionChanged`: decrypt drops them (see
[decrypt_events](#decrypt_events--batch-self-contained)). Rust's
`GroupChange` is `#[non_exhaustive]`, as is each variant with named fields.

### GroupText

A group title or description as a received event carries it. `text` carries
the value decrypted with the key for the event's version, from the call's
key map or the key cache (`decrypt_events` reads a create's key from the key
change in the same batch), or the plaintext an event that names no key
version carries. `unavailable` carries `raw`, the value as the event carries
it, when that key isn't there or the value doesn't decrypt under it; the
rest of the event still decrypts, so a create without its key still returns
its members and admins. 0.5.x apps sent titles as plaintext while naming a
key version: their titles arrive as `unavailable` with the title in `raw`,
so show `raw` when a title isn't decryptable. A member removal's
re-encryptions of the title and description aren't changes, and decrypt
drops them.

```typescript
// JS/WASM
type GroupText = { kind: 'text'; text: string } | { kind: 'unavailable'; raw: string };
```

| Binding | Shape | `kind` values |
|---------|-------|---------------|
| Rust | `GroupText::Text { text }` / `GroupText::Unavailable { raw }` enum, `#[non_exhaustive]` like each variant | — |
| JS/WASM | `GroupText` union above | `'text'`, `'unavailable'` |
| Python | `GroupText` `TypedDict` (`kind`, `text`, `raw`), exported from `chat_xdk`; the event `dict` holds it | `"Text"`, `"Unavailable"` |
| Go | `chatxdk.GroupText` struct (`Kind`, `Text`, `Raw`); decode `GroupChangeEvent.Change` into a struct with `GroupText` fields | `"Text"`, `"Unavailable"` |
| .NET | `GroupText` class (`Kind`, `Text`, `Raw`); decrypted JSON deserializes with `JsonSerializer.Deserialize<GroupText>` | `"Text"`, `"Unavailable"` |
| JVM | `Types.GroupText` (`kind`, `text`, `raw`); decrypted JSON converts with `ObjectMapper.treeToValue(node, GroupText.class)` | `"Text"`, `"Unavailable"` |
| Ruby | `ChatXdk::GroupText` (`kind`, `text`, `raw`; `GroupText.from_h(hash)`) | `"Text"`, `"Unavailable"` |
| PHP | `GroupText` (`kind`, `text`, `raw`; `GroupText::fromArray($arr)`) | `"Text"`, `"Unavailable"` |

```rust
match change {
    GroupChange::TitleChanged { new_title, .. } => match new_title {
        GroupText::Text { text, .. } => show_title(&text),
        GroupText::Unavailable { raw, .. } => show_title(&raw),
        _ => {}
    },
    _ => {}
}
```

### SettingsChange

Payload when `type` is `"settingsChange"` (JS) / `"SettingsChange"` (Python).

```typescript
// JS/WASM
type SettingsChange =
  | { setting: 'messageDuration'; ttlMsec: number; applyToAll: boolean }
  | { setting: 'messageDurationRemoved' }
  | { setting: 'muted' }
  | { setting: 'unmuted' }
  | { setting: 'archived' }
  | { setting: 'unarchived' }
  | { setting: 'screenCaptureDetectionEnabled' }
  | { setting: 'screenCaptureDetectionDisabled' }
  | { setting: 'screenCaptureBlockingEnabled' }
  | { setting: 'screenCaptureBlockingDisabled' }
  | { setting: 'unknown' };
```

### FailureType

Payload when `type` is `"failure"` (JS) / `"Failure"` (Python).

```typescript
// JS/WASM (camelCase values)
type FailureType =
  | 'emptyDetail'
  | 'internalError'
  | 'contentsTooLarge'
  | 'tooManyMessages'
  | 'invalidSenderSignature'
  | 'nonLatestKeyVersion'
  | 'recipientNotTrusted'
  | 'recipientKeyChanged'
  | 'onlyEncryptedMessagesAllowed'
  | 'requesterNotAdmin'
  | 'flaggedAsSpam'
  | 'rateLimitUpsell'
  | 'signatureFailedToVerifyAgainstPublicKey'
  | 'genericError'
  | 'senderNotGroupMember'
  | 'invalidSignatureVersion'
  | 'invalidPinRequest'
  | 'tooManyPins'
  | 'unknown';

type RateLimitTier =
  | 'free'
  | 'verifiedPhone'
  | 'premium'
  | 'premiumPlus'
  | 'premiumBusiness'
  | 'unknown';
```

Failure events include an optional `rateLimitTier` (JS) / `rate_limit_tier`
(Python) when the failure type is `rateLimitUpsell` (JS) / `RateLimitUpsell`
(other bindings).

### AttachmentInfo

Parsed from decrypted message content. Uses `attachmentType` (JS) / `attachment_type` (Python) for discrimination.

```typescript
// JS/WASM
type AttachmentInfo =
  | { attachmentType: 'media'; mediaHashKey?: string; dimensions?: { width?: number; height?: number }; mediaType?: string; durationMillis?: number; filesizeBytes?: number; filename?: string; attachmentId?: string; plaintextSha256?: string }
  | { attachmentType: 'url'; url?: string; bannerImageMediaHashKey?: string; faviconImageMediaHashKey?: string; displayTitle?: string; attachmentId?: string }
  | { attachmentType: 'post'; restId?: string; postUrl?: string; attachmentId?: string }
  | { attachmentType: 'unifiedCard'; url?: string; attachmentId?: string }
  | { attachmentType: 'money'; fallbackText?: string };
```
