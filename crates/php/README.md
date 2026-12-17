# chat-xdk PHP bindings

PHP bindings for the X Chat SDK — encryption for X Direct Messages.

## Architecture

```
PHP (XDevPlatform\ChatXdk) -> ext-ffi -> native shared library (libchat_xdk_ffi) -> chat-xdk-core
```

The native library is `libchat_xdk_ffi`, the C ABI shared library built from `crates/ffi` and loaded via PHP's built-in `ext-ffi` extension. Complex values cross the FFI boundary as JSON UTF-8 strings.

## Prerequisites

- **PHP 8.1+** with `ext-ffi` and `ext-json` enabled (Linux prebuilts require glibc 2.17 or later)
- Recommended: `ext-apcu` (shared-memory feature-switch cache across PHP-FPM workers), `ext-curl`, `ext-zlib`
- **Rust** (stable) only if building `chat_xdk_ffi` from source

## Installation

Install with Composer:

```bash
composer require xdevplatform/chat-xdk
vendor/bin/chat-xdk-install-native
```

`chat-xdk-install-native` fetches `native-checksums.json` and the prebuilt shared library for the current platform (`osx-arm64`, `osx-x64`, `linux-x64`, `linux-arm64`, or `win-x64`) from the matching GitHub Release, verifies its SHA-256 checksums, and places it under `crates/php/native/<rid>/`. You can also wire it into your application's `composer.json` `post-install-cmd` and `post-update-cmd` scripts:

```json
{
  "scripts": {
    "post-install-cmd": ["@php vendor/bin/chat-xdk-install-native"],
    "post-update-cmd": ["@php vendor/bin/chat-xdk-install-native"]
  }
}
```

### Library resolution order

1. `CHAT_XDK_LIB_PATH` environment variable (direct file path or directory)
2. Installed `crates/php/native/<rid>/<lib>` inside the package directory
3. System dynamic linker search path (`libchat_xdk_ffi.so`, `libchat_xdk_ffi.dylib`, or `chat_xdk_ffi.dll`)

## PHP-FPM and `ffi.enable=preload`

PHP defaults to `ffi.enable=preload`, which permits `FFI::cdef()` in CLI scripts but restricts web requests (PHP-FPM / Apache) to preloaded FFI scopes only.

To run under PHP-FPM with the default `ffi.enable=preload`, configure OPcache preloading in `php.ini`:

```ini
opcache.enable=1
opcache.preload=/path/to/vendor/xdevplatform/chat-xdk/crates/php/preload.php
opcache.preload_user=www-data
```

Or require `vendor/xdevplatform/chat-xdk/crates/php/preload.php` from your application's existing preload script. The SDK loads the preloaded `chat_xdk` FFI scope automatically during web requests and falls back to `FFI::cdef()` in CLI scripts (or when `ffi.enable=true` is set).

## Local development & tests

From the repository root, build the native library and run the PHP test suite:

```bash
make php-test
```

Or run directly against a local build:

```bash
cargo build -p chat-xdk-ffi --release
CHAT_XDK_LIB_PATH="$PWD/target/release" php -d ffi.enable=true crates/php/tests/run.php
```

With Composer / PHPUnit installed (from the repository root):

```bash
composer install
CHAT_XDK_LIB_PATH="$PWD/target/release" vendor/bin/phpunit -c crates/php/phpunit.xml.dist
```

## Quick Start

```php
<?php

use XDevPlatform\ChatXdk\Chat;
use XDevPlatform\ChatXdk\DecryptEventParams;
use XDevPlatform\ChatXdk\DecryptEventsParams;
use XDevPlatform\ChatXdk\EncryptMessageParams;
use XDevPlatform\ChatXdk\EncryptReactionParams;
use XDevPlatform\ChatXdk\EncryptReplyParams;
use XDevPlatform\ChatXdk\ImportKeysParams;
use XDevPlatform\ChatXdk\SetIdentityParams;

$chat = new Chat();
try {
    // Load a key blob + its registered version, then set the session once:
    // identity, the opt-in conversation-key cache, and the signing-key store.
    // Or pass the X API's Juicebox config to new Chat($juiceboxConfigJson)
    // and call $chat->unlock($pin).
    $chat->importKeys(new ImportKeysParams(
        keys: $exportedBytes,
        signingKeyVersion: $registeredKeyVersion,
    ));
    $chat->setIdentity(new SetIdentityParams(
        userId: $myUserId,
        signingKeyVersion: $registeredKeyVersion,
    ));
    $chat->setCacheKeys(true);
    $chat->setSigningKeys($signingKeys);
    $chat->addSigningKeys($newMemberSigningKeys);

    // Batch load — omitted signingKeys fall back to the store; verified
    // conversation keys populate the cache.
    $batch = $chat->decryptEvents(new DecryptEventsParams(events: $rawEventB64List));

    foreach ($batch->unverifiedKeyChanges as $index => $change) {
        error_log("{$index} {$change->reason->value} {$change->senderId}");
    }

    // Individual events: omitted conversationKeys and signingKeys resolve from
    // the session stores.
    $event = $chat->decryptEvent(new DecryptEventParams(eventB64: $eventB64));
    $conversationId = $event['conversation_id'];

    // Sending resolves the identity and conversation key from the session too.
    $payload = $chat->encryptMessage(new EncryptMessageParams(
        conversationId: $conversationId,
        text: 'hi!',
    ));
    $reply = $chat->encryptReply(new EncryptReplyParams(
        conversationId: $conversationId,
        text: 'pong',
        replyToEvent: $eventB64,
    ));
    $reaction = $chat->encryptAddReaction(new EncryptReactionParams(
        emoji: '👍',
        targetEvent: $eventB64,
    ));
} finally {
    $chat->close();
}
```

Always call `$chat->close()` (typically in a `finally` block) to release native resources and wipe private keys from memory promptly; `__destruct()` also frees the handle if it was not closed explicitly.

## Other users' public keys

Set a resolver callable with `setResolvePublicKeys()` and the chat fetches missing public keys from `GET /2/users/{id}/public_keys` automatically:

```php
$chat->setResolvePublicKeys(function (array $userIds): array {
    $records = [];
    foreach ($userIds as $userId) {
        // The "data" array of GET /2/users/{id}/public_keys from your X API client.
        $records[$userId] = fetchPublicKeys($userId);
    }
    return $records;
});

// Fetches missing signing keys automatically, stores them, and decrypts again.
$page = $chat->decryptEvents(new DecryptEventsParams(events: $rawEventB64List));

// Fetches missing member identity keys automatically before encrypting the key.
$created = $chat->prepareGroupCreate(new GroupCreateParams(
    conversationId: $groupId,
    memberIds: $memberIds,
    adminIds: $adminIds,
));
```

Setting a resolver turns the key cache on (`setCacheKeys(true)`). Without a resolver, use `$chat->missingPublicKeys($page)` and `$chat->addPublicKeys($records)`. Connected apps on those records are handled automatically — post `requestBody` using `restConversationId` in the URL path, and pass `clientAppId` once on `SetIdentityParams` to enable connected-app mode when acting on behalf of a user who connected your app (see [Connected apps](../../docs/API.md#connected-apps)).

## Conversation keys and send recovery

Set a resolver callable with `setResolveConversationKeys()` to fetch keys from `GET /2/chat/conversations/:id/keys` on a cold cache or during `decryptEvents()` / `recoverSend()`:

```php
// $conversationId is already in REST form ("A-B" for 1:1, "g..." for groups).
$chat->setResolveConversationKeys(
    fn (string $conversationId, array $keyVersions): array =>
        fetchConversationKeys($conversationId, $keyVersions)
);

$sent = $chat->encryptMessage(new EncryptMessageParams(
    conversationId: '100:200',
    text: 'hello',
));
$recovery = $chat->recoverSend(new RecoverSendParams(
    conversationId: '100:200',
    problem: SendProblem::ConversationKeyOutOfDate,
));
```

The resolver receives the REST id (`A-B` for 1:1, `g…` for groups) while signing and the key cache stay on canonical `A:B`. Use `addConversationKeys($records)` to verify and cache records directly: v6+ verified keys are send-eligible, while historical pre-v6 keys are cached for decryption only (unless they downgrade an established v6+ sequence floor); sending and `recoverSend()` require v6+.

### Many users, many conversations

- **One chat per signed-in user.** Keep one `Chat` per signed-in user for all of that user's conversations; never create one per conversation.
- **One resolver for every chat.** Share a public-key TTL cache behind `setResolvePublicKeys()` (and call `invalidate($userIds)` before `recoverSend()` with `SendProblem::RecipientKeyChanged`). [`examples/php/src/MultiUser.php`](../../examples/php/src/MultiUser.php) provides `SharedPublicKeys` and `UserChats`.
- **Add keys, don't replace them.** With a resolver set, add keys with `addSigningKeys()` or `addPublicKeys()` rather than `setSigningKeys()`.

See [Many users, many conversations](../../docs/API.md#many-users-many-conversations).

## API

See the **PHP** column of the unified tables in [`docs/API.md`](../../docs/API.md) for the full method list, parameters, and return types. Files (media) are covered under [Files (Media)](../../docs/API.md#files-media).

Stateless helpers (base64/hex, MIME sniff, image dimensions, `encryptedFileSize`, UTF-16 entity offset helpers) live on **`XDevPlatform\ChatXdk\ChatXdkUtilities`**.

## Network access & PHP-FPM caching

Each chat performs one anonymous `GET https://api.x.com/2/chat/features` read to fetch the X API's feature switches that pick the send format. Because PHP-FPM has no background threads, answers (and retry backoff windows after failures) are cached across requests in **APCu** when `ext-apcu` is enabled, or in atomic per-URL files under `sys_get_temp_dir()` otherwise. The request carries no credentials or cookies, follows no redirects, enforces a 2 s total timeout and 64 KiB body cap, honors `HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY` / `NO_PROXY` and `CHAT_XDK_API_BASE_URL`, never throws or fails an SDK call, and keeps default switch values (`v1_send` defaults to on, so sends use v1 unless an answer explicitly returns `false`) on any failure.

## Security limitations

The underlying protocol provides **no forward secrecy and no post-compromise security**: compromise of an identity private key exposes all conversation keys ever encrypted to that public key — and therefore all past and future messages in those conversations. Key rotation does not retroactively protect messages encrypted under a previous key. See [docs/CRYPTO.md — Known Limitations](../../docs/CRYPTO.md#known-limitations).

## License

MIT — see the repo [`LICENSE`](../../LICENSE). Third-party notices: [`THIRD_PARTY_NOTICES.md`](../../THIRD_PARTY_NOTICES.md).
