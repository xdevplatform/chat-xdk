# chat-xdk Ruby bindings

Ruby bindings for the X Chat SDK — encryption for X Direct Messages.

## Architecture

```
Ruby (ChatXdk) → Ruby FFI → Rust cdylib (libchat_xdk_ffi) → chat-xdk-core
```

The native library is `libchat_xdk_ffi`, the C ABI shared library built from `crates/ffi` and loaded via the [`ffi`](https://rubygems.org/gems/ffi) gem. Complex values cross the FFI boundary as JSON UTF-8 strings.

## Prerequisites

- **Ruby 3.0+**
- **Rust** (stable) if building the native `chat_xdk_ffi` library from source

## Installation

Add to your `Gemfile`:

```ruby
gem "chat_xdk"
```

Published platform gems bundle `libchat_xdk_ffi` for macOS (`arm64-darwin`, `x86_64-darwin`), Linux (`x86_64-linux`, `aarch64-linux`; glibc 2.17 or later), and Windows (`x64-mingw-ucrt`).

## Local development & tests

From the repo root, build the native library and run the Ruby test suite:

```bash
make ruby-test
```

Or run directly against a local build by setting `CHAT_XDK_LIB_PATH`:

```bash
cargo build -p chat-xdk-ffi --release
cd crates/ruby
CHAT_XDK_LIB_PATH=../../target/release bundle exec rake test
```

## Quick Start

```ruby
require "chat_xdk"

ChatXdk::Chat.open do |chat|
  # Load a key blob + its registered version, then set the session once:
  # identity, the opt-in conversation-key cache, and the signing-key store.
  # Or pass the X API's Juicebox config to Chat.open(juicebox_config_json) and
  # call chat.unlock(pin).
  chat.import_keys(
    ChatXdk::ImportKeysParams.new(keys: exported_bytes, signing_key_version: registered_key_version)
  )
  chat.set_identity(
    ChatXdk::SetIdentityParams.new(user_id: my_user_id, signing_key_version: registered_key_version)
  )
  chat.set_cache_keys(true)
  chat.set_signing_keys(signing_keys)
  # set_signing_keys replaces the stored keys; add_signing_keys adds to them.
  chat.add_signing_keys(new_member_signing_keys)

  # Batch load — omitted signing_keys fall back to the store; verified
  # conversation keys populate the cache.
  batch = chat.decrypt_events(ChatXdk::DecryptEventsParams.new(events: raw_event_b64_list))

  batch.unverified_key_changes.each do |index, change|
    warn "#{index} #{change.reason} #{change.sender_id}"
  end

  # Individual events: omitted conversation_keys and signing_keys resolve from
  # the session stores.
  event = chat.decrypt_event(ChatXdk::DecryptEventParams.new(event_b64: event_b64))
  conversation_id = event["conversation_id"]

  # Sending resolves the identity and conversation key from the session too.
  payload = chat.encrypt_message(
    ChatXdk::EncryptMessageParams.new(conversation_id: conversation_id, text: "hi!")
  )
  reply = chat.encrypt_reply(
    ChatXdk::EncryptReplyParams.new(conversation_id: conversation_id, text: "pong", reply_to_event: event_b64)
  )
  reaction = chat.encrypt_add_reaction(
    ChatXdk::EncryptReactionParams.new(target_event: event_b64, emoji: "👍")
  )
end
```

Always call `chat.close` (or use `Chat.open { |chat| ... }`) to release native
resources and wipe private keys from memory. A `Chat` instance is thread-safe
and releases Ruby's GVL during blocking native calls.

## Other users' public keys

Set a resolver block or callable with `set_resolve_public_keys` and the chat
fetches missing public keys from `GET /2/users/{id}/public_keys` automatically:

```ruby
chat.set_resolve_public_keys do |user_ids|
  user_ids.each_with_object({}) do |user_id, records|
    # The "data" array of GET /2/users/{id}/public_keys from your X API client.
    records[user_id] = fetch_public_keys(user_id)
  end
end

# Fetches missing signing keys automatically, stores them, and decrypts again.
page = chat.decrypt_events(ChatXdk::DecryptEventsParams.new(events: raw_event_b64_list))

# Fetches missing member identity keys automatically before encrypting the key.
created = chat.prepare_group_create(
  ChatXdk::GroupCreateParams.new(conversation_id: group_id, member_ids: member_ids, admin_ids: admin_ids)
)
```

Setting a resolver turns the key cache on (`set_cache_keys(true)`). Without a
resolver, use `chat.missing_public_keys(page)` and `chat.add_public_keys(records)`.
Connected apps on those records are handled automatically — post `request_body`
using `rest_conversation_id` in the URL path, and pass `client_app_id:` once on
`ChatXdk::SetIdentityParams.new(...)` to enable connected-app mode for 1:1 and
group sends, actions, and key changes (see [Connected apps](../../docs/API.md#connected-apps)).

## Conversation keys and send recovery

Set a resolver block or callable with `set_resolve_conversation_keys` to fetch
keys from `GET /2/chat/conversations/:id/keys` on a cold cache or during
`decrypt_events` / `recover_send`:

```ruby
# conversation_id is already in REST form ("A-B" for 1:1, "g..." for groups).
chat.set_resolve_conversation_keys do |conversation_id, key_versions|
  fetch_conversation_keys(conversation_id, key_versions)
end

sent = chat.encrypt_message(ChatXdk::EncryptMessageParams.new(conversation_id: "100:200", text: "hello"))
recovery = chat.recover_send(
  ChatXdk::RecoverSendParams.new(
    conversation_id: "100:200",
    problem: ChatXdk::SendProblem::CONVERSATION_KEY_OUT_OF_DATE
  )
)
```

The resolver receives the REST id (`A-B` for 1:1, `g…` for groups) while
signing and the key cache stay on canonical `A:B`. Use
`add_conversation_keys(records)` to verify and cache records directly: v6+
verified keys are send-eligible, while historical pre-v6 keys are cached for
decryption only (unless they downgrade an established v6+ sequence floor);
sending and `recover_send` require v6+.

### Many users, many conversations

- **One chat per signed-in user.** Keep one `Chat` per signed-in user for all
  of that user's conversations; never create one per conversation.
- **One resolver for every chat.** Share a process-wide public-key TTL cache
  behind `set_resolve_public_keys` (and call `invalidate(user_ids)` before
  `recover_send` with `SendProblem::RECIPIENT_KEY_CHANGED`).
  [`examples/ruby/lib/multi_user.rb`](../../examples/ruby/lib/multi_user.rb)
  has both (`SharedPublicKeys` and `UserChats`).
- **Add keys, don't replace them.** With a resolver set, add keys with
  `add_signing_keys` or `add_public_keys` rather than `set_signing_keys`.

See [Many users, many
conversations](../../docs/API.md#many-users-many-conversations).

## API

See the **Ruby** column of the unified tables in [`docs/API.md`](../../docs/API.md) for the full method list, parameters, and return types. Files (media) are covered under [Files (Media)](../../docs/API.md#files-media).

Stateless helpers (base64/hex, MIME sniff, image dimensions, `encrypted_file_size`, `utf8_byte_offset_to_utf16`, `code_point_offset_to_utf16`) live on the **`ChatXdk`** module.

## Network access

Each chat makes one kind of request itself: an anonymous
`GET https://api.x.com/2/chat/features` in the background, which reads the X
API's feature switches that pick the format the SDK sends in. It runs when a
chat is created, again once `set_identity` gives it a sender bucket
(`?bucket=<last four digits of user_id>`), and every 5 minutes after each
answer, retrying failed reads with exponential backoff up to 5 minutes. The
request carries no credentials or cookies, follows no redirects, never delays
or fails an SDK call, and honors `HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY` /
`NO_PROXY` as well as `CHAT_XDK_API_BASE_URL`.

## Security limitations

The underlying protocol provides **no forward secrecy and no post-compromise
security**: compromise of an identity private key exposes all conversation
keys ever encrypted to that public key — and therefore all past and future
messages in those conversations. Key rotation does not retroactively protect
messages encrypted under a previous key. See
[docs/CRYPTO.md — Known Limitations](../../docs/CRYPTO.md#known-limitations).

## License

MIT — see the repo [`LICENSE`](../../LICENSE). Third-party notices:
[`THIRD_PARTY_NOTICES.md`](../../THIRD_PARTY_NOTICES.md).
