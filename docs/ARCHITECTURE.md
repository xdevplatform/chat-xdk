# X Chat SDK — Architecture

## Table of Contents

1. [Overview](#1-overview)
2. [System Context](#2-system-context)
3. [Module Architecture](#3-module-architecture)
   - [Feature Switches](#feature-switches)
4. [Component Deep Dive](#4-component-deep-dive)
   - [4.1 Crypto Module](#41-crypto-module)
   - [4.2 Keys Module](#42-keys-module)
   - [4.3 Protocol Module](#43-protocol-module)
   - [4.4 Public API](#44-public-api)
5. [Data Flow](#5-data-flow)

---

## 1. Overview

The X Chat Rust SDK is a **cryptographic library** for encrypted direct messaging. It handles all encryption, decryption, signing, and key management operations.

### What the SDK Does

| Responsibility | Description |
|---------------|-------------|
| **Key Generation** | Generate EC P-256 identity and signing keypairs |
| **Key Storage** | Store/retrieve keys via Juicebox SDK (PIN-protected) |
| **Encryption** | Encrypt message payloads with conversation keys |
| **Decryption** | Decrypt incoming event payloads |
| **Signing** | Sign outgoing messages with signing key |
| **Verification** | Verify signatures on incoming messages |
| **Conversation Key Management** | Generate, encrypt, and distribute conversation keys |

### What the SDK Does NOT Do

| Not Responsible For | Who Handles It |
|--------------------|----------------|
| **HTTP Communication** | Developer's application code; the SDK's only request is its anonymous [feature-switch fetch](#feature-switches) |
| **REST API Calls** | Developer calls `/2/chat/*` endpoints directly |
| **Webhook Server** | Developer hosts their own webhook endpoint |
| **Message Persistence** | Developer's database/storage |
| **OAuth Token Management** | Developer's auth infrastructure |

### Core Guarantee

```
┌─────────────────────────────────────────────────────────────────┐
│  Developer gives SDK: plaintext + keys                          │
│  SDK returns: encrypted blob + signature                        │
│                                                                 │
│  Developer gives SDK: encrypted blob + keys                     │
│  SDK returns: plaintext (after verification)                    │
└─────────────────────────────────────────────────────────────────┘
```

---

## 2. System Context

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                           Developer's Environment                           │
│                                                                             │
│  ┌──────────────────────────────────────────────────────────────────────┐   │
│  │                     Developer's Application                          │   │
│  │                                                                      │   │
│  │   ┌─────────────┐      ┌─────────────┐      ┌─────────────────────┐  │   │
│  │   │  HTTP       │      │  Webhook    │      │  Business Logic     │  │   │
│  │   │  Client     │      │  Handler    │      │  & Storage          │  │   │
│  │   └──────┬──────┘      └──────┬──────┘      └──────────┬──────────┘  │   │
│  │          │                    │                        │             │   │
│  │          │     ┌──────────────┴────────────────────────┘             │   │
│  │          │     │                                                     │   │
│  │          │     ▼                                                     │   │
│  │   ┌──────┴─────────────────────────────────────────────────────────┐ │   │
│  │   │                    Rust Chat SDK (this library)                │ │   │
│  │   │  ┌─────────┐  ┌─────────┐  ┌──────────┐  ┌───────────────────┐ │ │   │
│  │   │  │ Crypto  │  │  Keys   │  │ Protocol │  │   Chat            │ │ │   │
│  │   │  │ Module  │──│ Module  │──│  Module  │──│   (Public API)    │ │ │   │
│  │   │  └─────────┘  └────┬────┘  └──────────┘  └───────────────────┘ │ │   │
│  │   └────────────────────┼───────────────────────────────────────────┘ │   │
│  │                        │                                             │   │
│  └────────────────────────┼─────────────────────────────────────────────┘   │
│                           │                                                 │
│                           ▼                                                 │
│                  ┌─────────────────┐                                        │
│                  │  Juicebox SDK   │  (External dependency)                 │
│                  │  (Key Storage)  │                                        │
│                  └─────────────────┘                                        │
└─────────────────────────────────────────────────────────────────────────────┘
                           │
          Developer's HTTP │ (SDK not involved, apart from its feature-switch fetch)
                           ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                              X Infrastructure                               │
│  ┌────────────────┐    ┌────────────────┐    ┌────────────────────────┐    │
│  │  /2/chat/ API  │    │  Chat Storage  │    │   Webhook Delivery     │    │
│  │   (REST)       │    │  (Encrypted)   │    │   (Push to Developer)  │    │
│  └────────────────┘    └────────────────┘    └────────────────────────┘    │
└─────────────────────────────────────────────────────────────────────────────┘
```

### SDK Boundary

The SDK is a **pure function library**. It transforms data but does not perform I/O (except Juicebox communication and the bindings' [feature-switch fetch](#feature-switches)):

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                              SDK Boundary                                   │
│                                                                             │
│  INPUTS (from developer):              OUTPUTS (to developer):              │
│  ─────────────────────────             ────────────────────────             │
│  • Plaintext messages                  • Encrypted payloads                 │
│  • Encrypted payloads                  • Decrypted plaintext                │
│  • Public keys (from API)              • Encrypted conversation keys        │
│  • Encrypted conv keys                 • Public keys (for API upload)       │
│  • PIN (for Juicebox)                  • Signatures                         │
│                                        • Verification results               │
│                                                                             │
│  EXTERNAL I/O (SDK handles):                                                │
│  ────────────────────────────                                               │
│  • Juicebox SDK communication (key storage/retrieval)                       │
│  • GET /2/chat/features, anonymous and non-blocking (bindings only)         │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## 3. Module Architecture

```
crates/core/src/
├── lib.rs                        # Public API exports & prelude
├── core.rs                       # ChatCore — platform-agnostic encryption engine
├── core/
│   ├── connected_app.rs          # Connected-app resolution and validation
│   ├── conversation.rs           # Canonical conversation-id handling
│   ├── conversation_key_store.rs # Conversation key fetch & send recovery
│   ├── decrypt.rs                # Event & batch decryption + verification
│   ├── encrypt.rs                # Message/reply/forward/reaction/edit encryption
│   ├── files.rs                  # Whole-file and streaming file encryption
│   ├── group_actions/            # Group & conversation metadata/settings prepares
│   ├── key_cache.rs              # Per-conversation key cache & encryption start
│   ├── media.rs                  # Media keys found from the event that carries the media
│   ├── public_keys.rs            # Public-key store and missing-key lookups
│   └── signing.rs                # Action-signature helpers and version floors
├── chat.rs                       # Chat — Juicebox wrapper over ChatCore
├── features.rs                   # Feature-switch fetch schedule and validation
├── params.rs                     # Public *Params input types
├── pipeline.rs                   # Stateless encrypt-sign pipeline (internal)
├── signatures.rs                 # Group operation action signatures
├── types.rs                      # Public types (Event, SendPayload, etc.)
├── error.rs                      # Error type hierarchy
├── utils.rs                      # base64/hex, MIME sniffing, image dimensions, UTF-16 offsets
│
├── crypto/                       # Layer 1: Cryptographic Primitives
│   ├── mod.rs
│   ├── keys.rs                   # Key type definitions (XChatKeyPair, etc.)
│   ├── key_factory.rs            # Key generation, ECDH, signing, verification
│   ├── hash.rs                   # SHA-256, HKDF-SHA256, HMAC-SHA256
│   ├── message_keys.rs           # Per-message and per-attachment key derivation
│   └── encryption.rs             # XSalsa20-Poly1305 message & secretstream file encryption
│
├── keys/                         # Layer 2: Key Lifecycle Management
│   ├── mod.rs
│   ├── juicebox.rs               # Juicebox SDK integration (PIN-protected storage)
│   ├── keypair_manager.rs        # In-memory key state
│   └── conversation_keys.rs      # Conversation key encrypt/decrypt
│
├── protocol/                     # Layer 3: Serialization Helpers
│   ├── mod.rs
│   ├── serialization.rs          # Base64 and JSON helpers
│   └── safe_reader.rs            # BoundedProtocol — caps Thrift collection sizes
│
└── thrift/                       # Layer 4: Generated Wire Types
    ├── mod.rs
    ├── event.rs                   # Generated from event.thrift
    ├── product.rs                 # Generated from product.thrift
    └── trees.rs                   # Generated from trees.thrift
```

### Platform Bindings

```
crates/
├── macros/                       # JsCamelCase derive — generates camelCase JS types
│
├── pyo3/                         # Python bindings via PyO3
│   └── src/lib.rs                # Thin wrapper: delegates to core Chat
│
├── ffi/                          # C ABI shared by Go, .NET, the JVM, Ruby, and PHP
│   └── src/lib.rs                # `chat_xdk.h` (cbindgen) and NativeMethods.g.cs (csbindgen)
│
├── wasm/                         # JavaScript/WASM bindings via wasm-bindgen
│   ├── src/lib.rs                # Thin wrapper: delegates to ChatCore
│   ├── js/                       # @xdevplatform/chat-xdk: JS wrapper, TypeScript types, tests
│   └── js-server/                # @xdevplatform/chat-xdk-server: adds importKeys/exportKeys
│
├── dotnet/                       # .NET bindings (P/Invoke over the ffi shared library)
│   └── dotnet/ChatXdk/           # C# package
│
├── jvm/                          # JVM bindings (JNA over the ffi shared library)
│   └── java/chatxdk/             # Java package
│
├── ruby/                         # Ruby bindings (Ruby FFI over the ffi shared library)
│   └── lib/chat_xdk/             # Ruby gem (`chat_xdk`)
│
└── php/                          # PHP bindings (ext-ffi over the ffi shared library)
    └── src/                      # Composer package (`xdevplatform/chat-xdk`)

go/chatxdk/                       # Go bindings (cgo over the ffi static archive)
```

### Feature Switches

The X API serves boolean feature switches at `GET /2/chat/features`, for
example `{"features":{"v1_send":false}}`. `v1_send` selects the send format:
v1 (per-message keys) by default, and v0 (the format 0.5.x sends) only when
an answer explicitly sets `v1_send` to `false`. The core holds the whole
policy: what to fetch, when to refresh and when to retry, how chats share an
answer, response validation and switch defaults. It never makes the request
itself. Each language binding performs each GET the core hands it, after the
delay the core sets for a refresh or a retry, with its own HTTP stack (`fetch`
in a browser), and hands the status and body back. A Rust app, or code that
calls the C ABI directly, is its own binding: it GETs the URL
`feature_switches_url` (`chat_xdk_feature_switches_url`) returns, on the same
schedule, and hands the status and body to `set_feature_switches`
(`chat_xdk_set_feature_switches` in the C ABI, whose header defines the
endpoint, timeout, body limit and refresh interval as `CHAT_XDK_FEATURES_*`),
which applies the same validation; without it, every switch uses its default
(`v1_send` on, so sends use v1):

- **When:** a chat reads the switches when it is created, again when
  `set_identity` gives it a sender whose bucket differs from the one it
  reads, and again 5 minutes after each answer while it lives, so a change at
  the X API reaches a running chat. Each answer replaces the one before. Chats
  that read the same URL share one request; a chat that joins it takes the
  latest answer at once. Until an answer for its URL arrives every switch
  uses its default (`v1_send` on, so sends start in v1).
- **Short-lived chats:** a URL's latest answer stays for 5 minutes after it
  arrived, also once no chat reads the URL. A chat created in that time takes
  it at once and reads the URL again when the answer's refresh is due. An app
  that creates a chat for each send therefore makes one request per URL every
  5 minutes, and falls back to defaults only for the chats it creates before
  the URL's first answer, or more than 5 minutes after its latest. A process
  that sends once and exits never has an answer: keep a chat alive to follow
  the switch.
- **Retries:** a request that fails is retried 1 s later, then after twice
  the previous wait, never more than 5 minutes apart, while a chat still
  waits for its answer. A failure keeps the answer the chats already have.
  The core sets each delay, and the binding waits it out before the GET.
  Reads stop once no chat that shares them is alive.
- **What it sends:** a GET with no credentials. Once `set_identity` has set
  the session identity, its URL carries the sender's bucket, the last four
  digits of the user id (`?bucket=1234`), and no other user data; the X API
  buckets a request without one by its address. Every chat of one sender
  reads the same bucket, so a change to `v1_send` applies to the same
  senders wherever they run. The GET sends and stores no cookies and follows
  no redirect: a 3xx answer is a status other than 200.
- **Non-blocking & error handling:** a network error, a request that takes
  more than 2 s in all, a status other than 200, a body over 64 KiB, or a
  body that isn't JSON with a `features` object changes no switch, and the
  request is retried. A switch whose value isn't a boolean is ignored and
  keeps its default. No request blocks or fails an SDK call.
- **Where it runs:** in the background, so creating a chat never waits for
  it: daemon threads in Python (one for each request under way, and one that
  waits for the times of the next), a goroutine in Go, a daemon thread in the
  JVM, a thread-pool task in .NET, a background thread in Ruby, and a promise
  in JavaScript. PHP-FPM has no background threads, so the PHP binding fetches
  per request and shares both answers and retry backoff windows across
  requests via APCu (or atomic files under `sys_get_temp_dir()` when APCu is
  unavailable), keeping the default switch values on any failure. From Node
  20.16 the request's socket and timer are unref'd, so it never keeps a
  process alive; on older Node, `fetch()` can hold the process open until the
  request ends, at most 2 s. A refresh or a retry waits on a timer that never
  keeps a process alive either. At exit, Python cuts short a request still
  under way, or a wait for the next one, and waits for it, so no thread is
  inside OpenSSL while OpenSSL cleans up. Every binding reads the body as it
  streams, up to one byte past 64 KiB, so a long body is never held whole;
  where a runtime can't stream it, the request fails.
- **Forked processes:** threads don't cross a fork, and a request under way
  on one can hold a lock, of the resolver's or of OpenSSL's, that the child
  could never take. So a Python process that forks with `os.fork` (gunicorn
  with `--preload`, a Celery prefork pool, `multiprocessing`) first waits for
  its requests under way, at most 2 s, then starts its reads again in the
  child for the chats the child inherited: a refresh when it is due, any
  other read at once. The package imports everything a request needs when it
  is imported, so a fork never finds a request's thread halfway through an
  import. A server that forks without telling Python gets neither, as uWSGI
  does unless `py-call-osafterfork` is set: there, create the chats in each
  worker (`lazy-apps`, or a post-fork hook) and turn `enable-threads` on, or
  the daemon threads never run.
- **Proxies:** each binding's HTTP stack decides. Python sends the request
  through the `http://` proxy that `HTTPS_PROXY` names, or `ALL_PROXY`,
  unless `NO_PROXY` exempts `api.x.com`, with the credentials in the proxy's
  URL sent to the proxy alone; with a proxy of any other scheme it connects
  directly. Go follows `HTTPS_PROXY` and `NO_PROXY`, .NET its default proxy
  (the same variables, or the system's settings on Windows), the JVM its
  default `ProxySelector` (`-Dhttps.proxyHost`, `-Dhttps.proxyPort`), and Ruby
  and PHP follow `HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY` / `NO_PROXY`. Node
  uses a proxy only where it is told to use the environment's
  (`NODE_USE_ENV_PROXY=1`), and a browser uses its own.
- **Another host name:** a process that reaches the X API under a host name
  other than `api.x.com` names its base URL in the `CHAT_XDK_API_BASE_URL`
  environment variable: with `https://api.example.com` there, a chat
  requests `https://api.example.com/2/chat/features`. The route, the bucket
  and everything else about the request stay the same. The core reads the
  variable when a chat starts its reads, that is when the chat is created
  and when its identity is set, so every binding follows it; WebAssembly
  has no environment, so in Node the wrapper hands the variable to the
  core, and a browser has none. `feature_switches_url` follows it too. A
  value that is not an `https://` or `http://` URL with a host, or that
  carries credentials, a query or a fragment, is ignored.
- **Browsers:** the request is a simple cross-origin GET (an `Accept` header
  and nothing else, so no preflight). A browser app reads the answer only
  while the endpoint sends `Access-Control-Allow-Origin: *`; without it the
  chat keeps its defaults (v1 sends) and the browser logs a CORS error for
  its request.

**Release gate:** before each release, check that
`GET https://api.x.com/2/chat/features` still answers with
`Access-Control-Allow-Origin: *`, so web clients can read the switches.

Nothing else in the SDK uses the network apart from Juicebox.

### Layer Dependencies

```
┌─────────────────────────────────────────────────────────┐
│  core.rs / chat.rs      Public API (ChatCore + Chat)    │
├─────────────────────────────────────────────────────────┤
│  pipeline.rs            Encrypt-sign pipeline           │
├─────────────────────────────────────────────────────────┤
│  thrift/                Generated wire types            │
├─────────────────────────────────────────────────────────┤
│  keys/                  Key lifecycle & Juicebox        │
├─────────────────────────────────────────────────────────┤
│  crypto/                Cryptographic primitives        │
└─────────────────────────────────────────────────────────┘
         │
         ▼
┌─────────────────────────────────────────────────────────┐
│  External: Juicebox Rust SDK                            │
└─────────────────────────────────────────────────────────┘
```

---

## 4. Component Deep Dive

### 4.1 Crypto Module

**Purpose**: Provides low-level cryptographic primitives that all other modules depend on. This is the foundation of the SDK's security guarantees. **No network I/O** — pure cryptographic transformations.

#### `crypto/keys.rs` — Key Type Definitions

Defines the core key types used throughout the SDK.

| Type | Description |
|------|-------------|
| `XChatKeyPair` | Container for a public/private key pair |
| `XChatPublicKey` | EC P-256 public key (65 bytes uncompressed, 33 bytes compressed) |
| `XChatPrivateKey` | EC P-256 private key (32-byte scalar), zeroized on drop |
| `XChatConversationKey` | 32-byte (256-bit) symmetric key for message encryption (XSalsa20-Poly1305 / secretstream) |
| `XChatPrivateKeys` | Container for identity + optional signing private keys |
| `KeypairPurpose` | Enum: `Identity` (ECDH) or `Signing` (ECDSA) |

All secret key types implement `Zeroize` and `ZeroizeOnDrop` to securely clear memory. `Debug` output is redacted for secrets.

#### `crypto/key_factory.rs` — Key Operations

Stateless utility struct (`KeyFactory`) providing all cryptographic key operations.

| Function | Description |
|----------|-------------|
| `generate_keypair(purpose)` | Generate EC P-256 keypair |
| `generate_conversation_key()` | Generate random 32-byte conversation key |
| `encrypt_with_public_key(pk, data)` | ECIES: ephemeral ECDH + X9.63 KDF + AES-128-GCM |
| `decrypt_with_private_key(sk, data)` | ECIES decryption |
| `sign(sk, payload)` | ECDSA P-256 signature |
| `verify(pk, sig, payload)` | ECDSA verification |
| `reconstruct_public_key(bytes, purpose)` | Deserialize public key from SEC1 bytes |
| `get_keypair_from_private_key_bytes(bytes, purpose)` | Derive full keypair from private key bytes |

**ECIES wire format**: `ephemeral_public_key (65 bytes) || ciphertext || tag (16 bytes)`

Uses `p256` and `aes-gcm` crates from RustCrypto. All functions are pure — no I/O.

#### `crypto/hash.rs` — Hash Utilities

| Function | Description |
|----------|-------------|
| `sha256(data)` | SHA-256 hash |
| `hmac_sha256(message, key)` | HMAC-SHA256 |
| `hkdf(secret, salt, len)` | HKDF-SHA256 key derivation |
| `hkdf_with_info(secret, salt, info, len)` | HKDF-SHA256 with an `info` input (message keys, attachment keys, and the id of a message with files) |
| `kdf2_sha256(shared_secret, shared_info, len)` | X9.63 KDF (used in ECIES) |

#### `crypto/message_keys.rs` — Message and Attachment Keys

| Function | Description |
|----------|-------------|
| `uses_message_key(contents_encryption_version)` | Whether a message is encrypted under a message key (version ≥ 1) |
| `derive_message_key(ckey, sender_id, message_id)` | Message key derived from the conversation key |
| `derive_attachment_key(message_key, attachment_id)` | Attachment key derived from the message key |
| `resolve_attachment_id(stored_id, message_id, index)` | The id an attachment's key derives from |
| `derive_media_message_id(ckey, ckey_version, sender_id, conversation_id, media_hash_keys)` | The id of an outgoing message with files, derived from what identifies the message |

See [CRYPTO.md — Message Keys](CRYPTO.md#message-keys) and
[CRYPTO.md — Media Keys](CRYPTO.md#media-keys).

Uses `sha2` and `hmac` crates.

#### `crypto/encryption.rs` — Message Encryption

Provides symmetric encryption for message payloads. Uses pure-Rust implementations that are WASM-compatible.

| Function | Description |
|----------|-------------|
| `encrypt_message(key, plaintext)` | XSalsa20-Poly1305 single-shot encryption |
| `decrypt_message(key, ciphertext)` | XSalsa20-Poly1305 decryption |
| `encrypt_file(key, reader, writer)` | `crypto_secretstream_xchacha20poly1305` file encryption, one chunk at a time |
| `decrypt_file(key, reader, writer)` | File decryption; rejects truncated files |
| `FileEncryptor::new(key)` | Incremental encryption (`push`/`finish`) for chunk-at-a-time processing |
| `FileDecryptor::new(key)` | Incremental decryption (`push`/`finish`); `finish` rejects truncated files |
| `encrypted_file_size(plaintext_size)` | Exact encrypted size of a file |

**Wire formats**:
- **Message**: `nonce (24 bytes) || tag (16 bytes) || ciphertext`
- **File**: `header (24B) || chunk_0 || chunk_1 || ...` (1024-byte plaintext chunks, 17-byte overhead per chunk)

The incremental `FileEncryptor` / `FileDecryptor` produce and consume this same wire format; output is identical regardless of how input is split across `push` calls.

Uses `xsalsa20poly1305` (messages) and `crypto_secretstream` (files) crates.

---

### 4.2 Keys Module

**Purpose**: Manages the lifecycle of cryptographic keys, including secure storage via Juicebox. This module **does** perform I/O to communicate with Juicebox.

#### `keys/juicebox.rs` — Secure Key Storage

Integrates with the Juicebox Rust SDK for PIN-protected key storage. Along with the bindings' anonymous [feature-switch fetch](#feature-switches), this is the only external I/O the SDK performs.

| Type / Function | Description |
|-----------------|-------------|
| `JuiceboxApi` trait | Abstraction over Juicebox SDK |
| `JuiceboxClient` | Production implementation using `juicebox_sdk` |
| `JuiceboxConfig` | Configuration with SDK config JSON, auth tokens, max guesses |
| `JuiceboxConfig::from_x_api_json` | Parses the X API Juicebox config JSON into `JuiceboxConfig`. Lives in core so every binding delegates to it (not duplicated per binding). |
| `register_private_key(pin, config, secret)` | Store keys with PIN |
| `recover_private_key(pin, config)` | Retrieve keys with PIN |
| `RecoverResult` | Enum: `Success(bytes)`, `Failure`, `KeyReconstructionFailed`, `NoTokens` |
| `RegisterResult` | Enum: `Success`, `Failure(reason)` |

Keys are stored as concatenated bytes: `identity_private (32 bytes) || signing_private (32 bytes)`.

#### `keys/keypair_manager.rs` — In-Memory Key State

Manages unlocked keys in memory. Uses `RwLock` for thread-safe interior mutability.

| Function | Description |
|----------|-------------|
| `new()` | Create manager (no keys loaded) |
| `has_keypair()` | Check if keys are in memory |
| `get_identity_keypair()` | Get identity keypair (returns `KeyError::NotUnlocked` if locked) |
| `get_signing_keypair()` | Get signing keypair |
| `set_keypairs(identity, signing)` | Load keypairs into memory |
| `load_from_private_keys(private_keys)` | Reconstruct full keypairs from private key bytes |
| `get_private_keys()` | Export private keys for backup/storage |
| `clear()` | Zeroize and remove keys from memory |

```
┌─────────────┐     set_keypairs()     ┌─────────────┐
│   Locked    │────────────────────────▶│  Unlocked   │
│ (no keys)   │                         │ (keys in    │
└─────────────┘                         │  memory)    │
       ▲                                └─────────────┘
       │              clear()                  │
       └───────────────────────────────────────┘
```

#### `keys/conversation_keys.rs` — Conversation Key Operations

| Function | Description |
|----------|-------------|
| `encrypt_conversation_key(ckey, recipient_pk)` | Encrypt a conversation key for one recipient using ECIES |
| `encrypt_conversation_key_for_recipients(ckey, recipients)` | Encrypt for list of `(user_id, public_key, version)` |
| `decrypt_conversation_key(encrypted, private_key)` | Decrypt a received conversation key |

---

### 4.3 Protocol Module

**Purpose**: Defines the wire format for messages and events, matching the Thrift definitions used by the X Chat API.

#### `thrift/event.rs` — Event Wire Types (generated)

Auto-generated from `event.thrift`. Key types:

| Type | Description |
|------|-------------|
| `MessageEvent` | Top-level event container with metadata and detail union |
| `MessageEventDetail` | Union: `MessageCreateEvent`, `ConversationKeyChangeEvent`, `GroupChangeEvent`, `MessageFailureEvent`, `MessageTypingEvent`, `MessageDeleteEvent`, `ConversationDeleteEvent`, `ConversationMetadataChangeEvent`, `MemberAccountDeleteEvent`, etc. |
| `MessageCreateEvent` | Encrypted message content with key version, notification, TTL |
| `ConversationKeyChangeEvent` | Conversation key version, participant encrypted keys, and optional connected-app owner encrypted keys |
| `MessageEventSignature` | Signature, public key version, signing public key, and optional `ThirdPartyAppSignature` |

#### `thrift/product.rs` — Content Wire Types (generated)

Auto-generated from `product.thrift`. Key types:

| Type | Description |
|------|-------------|
| `MessageEntryHolder` | Wrapper for `MessageEntryContents` union |
| `MessageEntryContents` | Union: `Message`, `ReactionAdd`, `ReactionRemove`, `MessageEdit`, `MarkConversationRead`, `MarkConversationUnread`, etc. |
| `MessageContents` | Text, entities, attachments, reply preview, forwarded message, quick reply, CTAs |
| `MediaAttachment` | Media with hash key, dimensions, type, duration, filesize |

#### `thrift/trees.rs` — Tree Wire Types (generated)

Auto-generated from `trees.thrift`. Contains ratchet tree structures for group key management.

#### `protocol/serialization.rs` — Helpers

| Function | Description |
|----------|-------------|
| `base64_encode(bytes)` | Standard base64 encoding |
| `base64_decode(str)` | Standard base64 decoding (accepts padded and unpadded input) |
| `to_json` / `from_json` | JSON (de)serialization helpers |

Thrift binary serialization (`serialize_thrift(value)`, for any
`TSerializable`) lives in `pipeline.rs`, next to the encrypt-sign pipeline
that uses it.

---

### 4.4 Public API

The public API lives in `core.rs`, `chat.rs`, `types.rs`, and `error.rs`.

#### `core.rs` — `ChatCore`

The platform-agnostic encryption engine. All crypto operations live here.
Both `Chat` (Juicebox) and WASM `Chat` delegate to `ChatCore`.

Holds:
- `keypair_manager: KeypairManager` — in-memory key state
- `reject_unverified: bool` — signature verification policy (defaults to `true`)
- `conversation_key_high_water: RwLock<HashMap<String, u64>>` — per-conversation monotonic high-water mark of verified key versions, backing the anti-downgrade guarantee on `latest_version`
- `ckce_verified_floor: RwLock<HashMap<String, BTreeMap<i32, i64>>>` — per-conversation earliest verified `sequence_id` per v6+ `signature_version`, rejecting newer-sequence signature-version downgrades while allowing older-sequence historical pre-v6 backfill
- `conversation_encryption_start: RwLock<HashMap<String, EncryptionStart>>` — per-conversation earliest observed encryption boundary (earliest `sequence_id` / `created_at_msec` and observed key versions), allowing pre-encryption unencrypted history while rejecting unencrypted messages at or after the encryption start point under `reject_unverified`
- `owner_user_id: RwLock<Option<String>>` — the session identity's user id, set by `set_identity`
- `conversation_key_cache` — the opt-in key cache (`set_cache_keys`): per conversation, every key version whose key change verified in `decrypt_events`, `decrypt_event`, `add_conversation_keys`, or `recover_send`, every key a prepare call of this instance made (all send-eligible), and historical pre-v6 keys accepted by `add_conversation_keys` (decrypt-only)
- `signing_key_cache` — other users' public keys, by user id and key version, filled by `set_signing_keys`, `add_signing_keys` and `add_public_keys`; the decrypt calls verify with it and the prepare calls that make a conversation key encrypt to it when they are passed no keys
- `public_key_lookups` — the public-key lookups `missing_public_keys` and `missing_public_keys_for` asked for, each remembered for a minute so it is not repeated
- `resolve_public_keys` — the Rust public-keys hook (`set_resolve_public_keys`); the other bindings keep their hook in their own language and call these same core methods around it, so no callback crosses the wasm, pyo3 or C boundary
- `resolve_conversation_keys` — the Rust conversation-keys hook (`set_resolve_conversation_keys`), backed by `GET /2/chat/conversations/:id/keys` with REST ids (`A-B` / `g…`); the other bindings likewise keep their hook in their own language and drive it through the core fetch-plan helpers

One `ChatCore` holds one user's keys and state for all of that user's
conversations. A process with several signed-in users keeps one per user
(see [API.md](API.md#many-users-many-conversations)).

The file methods (`encrypt_file` / `file_encryptor` / `decrypt_file` /
`file_decryptor`) need no session identity: `core/media.rs` finds the
attachment a media hash key names in the given message event — the outgoing
message's `event_b64` when encrypting, the delivered event when decrypting —
and derives its key from the message's conversation key: the key passed (or
cached) for the message's version when encrypting, the key map's entry for
it when decrypting (see [CRYPTO.md — Media Keys](CRYPTO.md#media-keys)).
`encrypt_file_with_key` and `decrypt_file_with_key` take no event: they
encrypt or decrypt a file under the raw key the caller passes, such as a
group's avatar image under the conversation key, with the `crypto/encryption.rs`
file functions.

#### `chat.rs` — `Chat` (Juicebox wrapper)

Thin wrapper over `ChatCore` that adds PIN-protected key storage via Juicebox.
Requires the `juicebox` feature flag.

Holds:
- `inner: ChatCore` — the encryption engine
- `config: JuiceboxConfig` — current Juicebox auth configuration
- `juicebox: Arc<dyn JuiceboxApi>` — Juicebox client for key storage

See [API.md](API.md) for the complete method reference.

#### `types.rs` — Developer-Facing Types

Every public enum and struct here, in `params.rs`, and in `error.rs` is
`#[non_exhaustive]`, so a release can add a variant or field without
breaking callers: params build with `new()` and `with_*` methods, and the
input types callers fill in (`PublicKeyInput`, `SigningKeyEntry`,
`EntityDescriptor`, …) with `new()`.

| Type | Description |
|------|-------------|
| `Event` | Enum with 12 variants: `Message`, `KeyChange`, `GroupChange`, `MessageDeleted`, `ConversationDeleted`, `Typing`, `ReadReceipt`, `MarkedUnread`, `Failure`, `SettingsChange`, `MemberDeleted`, `Unknown` |
| `Message` | Decrypted message with content, metadata, attachments, verification status |
| `MessageContent` | Enum: `Text`, `Reaction`, `ReactionRemoved`, `Edit`, `MarkRead`, `MarkUnread`, `Unknown` |
| `SendPayload` | Encrypted content + signature + metadata ready for the X API |
| `PublicKeys` | Identity + signing public keys (base64) |
| `PublicKeyRegistrationPayload` | Registration payload for the X API |
| `EntityDescriptor` | Rich-text entity descriptor (URL, mention, hashtag) with UTF-16 code-unit offsets `[start, end)`; used by `EncryptMessageParams`, `EncryptReplyParams`, `EncryptForwardParams`, and `EncryptEditParams` |

#### `error.rs` — Error Hierarchy

| Type | Description |
|------|-------------|
| `SdkError` | Top-level: `Crypto`, `Key`, `Juicebox`, `Serialization`, `Parse`, `InvalidState`, `InvalidInput`; `kind()` names the failure as every binding does |
| `CryptoError` | Key generation, encryption, decryption, signing, verification failures |
| `KeyError` | `NotUnlocked`, `NotFound`, `WeakPin`, `ReconstructionFailed` |
| `JuiceboxError` | `InvalidPin`, `NotRegistered`, `InvalidAuth`, `UpgradeRequired`, `Transient`, `RateLimitExceeded`, etc. |
| `SerializationError` | JSON, Base64, Thrift, format errors |

---

## 5. Data Flow

### 5.1 Registration Flow (One-Time)

```
Developer                          SDK                           Juicebox
    │                               │                               │
    │  chat.generate_keypairs()     │                               │
    │──────────────────────────────▶│                               │
    │                               │  KeyFactory::generate_keypair │
    │                               │  (identity + signing)         │
    │  payload                      │                               │
    │◀──────────────────────────────│                               │
    │                               │                               │
    │  POST /2/users/{id}/          │                               │
    │    public_keys                │                               │
    │  (developer calls X API)      │                               │
    │                               │                               │
    │  chat.update_config(config)   │                               │
    │  chat.setup(pin)              │                               │
    │──────────────────────────────▶│                               │
    │                               │  JuiceboxApi::register(...)   │
    │                               │──────────────────────────────▶│
    │                               │              Ok               │
    │                               │◀──────────────────────────────│
    │       PublicKeys              │                               │
    │◀──────────────────────────────│                               │
    ▼                               ▼                               ▼
```

### 5.2 Unlock Flow (On Startup)

```
Developer                          SDK                           Juicebox
    │                               │                               │
    │  chat.unlock(pin)             │                               │
    │──────────────────────────────▶│                               │
    │                               │  JuiceboxApi::recover(...)    │
    │                               │──────────────────────────────▶│
    │                               │    private_key_bytes          │
    │                               │◀──────────────────────────────│
    │                               │                               │
    │                               │  Reconstruct keypairs         │
    │                               │  Load into KeypairManager     │
    │              Ok               │                               │
    │◀──────────────────────────────│                               │
    ▼                               ▼                               ▼
```

### 5.3 Sending a Message

```
Developer                          SDK
    │                               │
    │  chat.encrypt_message(params)  (supports entities, attachments)
    │──────────────────────────────▶│
    │                               │  1. Resolve inputs: sender_id / signing_key_version
    │                               │     from params or the session identity (set_identity);
    │                               │     the raw conversation key + version from params or
    │                               │     the opt-in key cache (filled earlier, by a
    │                               │     verified key change in decrypt_events or
    │                               │     decrypt_event, or by a prepare call)
    │                               │  2. Build rich-text entities (if provided)
    │                               │  3. Serialize text + entities as Thrift MessageEntryHolder
    │                               │  4. Take the message id (derived from the files'
    │                               │     media hash keys for a message with files, random
    │                               │     otherwise); derive the message key from the
    │                               │     conversation key, sender id, and message id;
    │                               │     encrypt with XSalsa20-Poly1305
    │                               │  5. Wrap in MessageCreateEvent with
    │                               │     contents_encryption_version 1
    │                               │  6. Sign the comma-separated component payload
    │                               │     (MessageCreateEvent,ids…,contents_b64,1), version "10"
    │                               │  7. Build MessageEventSignature and the event_b64
    │  SendPayload                  │
    │◀──────────────────────────────│
    │                               │
    │  (message with files) chat.encrypt_file(params) per file
    │  with SendPayload.event_b64 and the file's media_hash_key
    │──────────────────────────────▶│  Find the attachment in the event; derive the
    │  encrypted file               │  message key and the attachment key; encrypt
    │◀──────────────────────────────│
    │                               │
    │  finish each upload, then POST /2/chat/conversations/{id}/messages
    │  (developer calls X API with SendPayload fields)
    ▼                               ▼
```

### 5.4 Receiving a Message

```
Developer                          SDK
    │                               │
    │  (receive from webhook or polling)
    │  encrypted_event from X API   │
    │                               │
    │  Step 1: Extract conversation keys ONCE (expensive ECIES per KeyChange)
    │  keys = chat.extract_conversation_keys(events)   // version → key map
    │──────────────────────────────▶│  ECIES P-256 decrypt of KeyChange events
    │  ConversationKeyResult        │
    │◀──────────────────────────────│
    │                               │
    │  Step 2: Decrypt each event (fast symmetric, repeat per message)
    │  chat.decrypt_event(params)   // event_b64, keys, signing_keys
    │──────────────────────────────▶│
    │                               │  1. Base64-decode event
    │                               │  2. Parse Thrift MessageEvent (TBinaryProtocol)
    │                               │  3. Route on event type
    │                               │  4. (MessageCreateEvent only) XSalsa20-Poly1305 decrypt,
    │                               │     under its message key when it uses one
    │                               │  5. Parse Thrift MessageEntryHolder
    │                               │  6. Verify signature (reject_unverified by default)
    │                               │  7. Validate any reply preview that embeds its raw
    │  Event                        │     source event, then map to the typed Event enum
    │◀──────────────────────────────│
    │                               │
    │  Step 3: Key change events (key map may be empty)
    │  chat.decrypt_event(params)   // the key change's event_b64, keys, signing_keys
    │──────────────────────────────▶│  Parse Thrift; verify the signature by
    │  Event::KeyChange             │  self-decrypting the conversation key
    │◀──────────────────────────────│
    │                               │
    │  Step 4: Unencrypted messages (conversation_key_version is None)
    │  chat.decrypt_event(params)   // event_b64, keys, signing_keys
    │──────────────────────────────▶│  1. Detect: conversation_key_version is None
    │                               │  2. If conversation is known encrypted and message is
    │  Event::Message               │     at/after its encryption start → rejected under
    │  (verified=false)             │     reject_unverified; pre-encryption history or
    │◀──────────────────────────────│     unencrypted conversations return verified=false
    ▼                               ▼
```

> In practice prefer the batch `decrypt_events`, which performs Step 1
> internally and verifies each event's signing-key binding. Its result lists
> the events whose sender's signing key it did not have
> (`missing_signing_keys`); with a public-keys hook set, the call fetches
> those users' keys and decrypts the batch once more.

---

## Appendix A: Crypto Algorithm Summary

| Operation | Algorithm | Rust Crate |
|-----------|-----------|------------|
| Identity/Signing Keys | EC P-256 | `p256` |
| Key Agreement | ECDH P-256 | `p256` |
| Digital Signatures | ECDSA P-256 | `p256`, `ecdsa` |
| Conversation Key | 32 random bytes (used with XSalsa20-Poly1305 / secretstream) | `rand` |
| Public Key Encryption | ECIES (ECDH + X9.63 KDF + AES-128-GCM) | `p256`, `aes-gcm` |
| Message Encryption | XSalsa20-Poly1305 | `xsalsa20poly1305` |
| File Encryption | `crypto_secretstream_xchacha20poly1305` | `crypto_secretstream` |
| Key Derivation | HKDF-SHA256 | `hmac`, `sha2` |
| Hashing | SHA-256 | `sha2` |
| HMAC | HMAC-SHA256 | `hmac` |
| Secure Memory | Zeroize on drop | `zeroize` |

---

## Appendix B: Wire Format Details

### Message Encryption (XSalsa20-Poly1305)
```
Input:  plaintext bytes
Output: nonce (24 bytes) || tag (16 bytes) || ciphertext
```

### File Encryption (crypto_secretstream_xchacha20poly1305)
```
Output: header (24B) || chunk_0 || chunk_1 || ...
Each chunk: ≤1041B (1024B plaintext + 17B ABYTES)
Tags: TAG_MESSAGE (intermediate), TAG_FINAL (last)
```

### ECIES (encrypt_with_public_key)
```
1. Generate ephemeral P-256 keypair
2. ECDH(ephemeral_private, recipient_public) → shared_secret
3. X9.63_KDF(shared_secret) → aes_key (16 bytes)
4. AES-128-GCM(aes_key, plaintext) → ciphertext + tag
5. Output: ephemeral_public (65 bytes) || ciphertext || tag (16 bytes)
```
