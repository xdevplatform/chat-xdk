# chat-xdk PHP example bot

A small encrypted X Chat echo bot built on the `xdevplatform/chat-xdk` PHP binding.

## Structure

- `src/ChatCore.php` — crypto core wrapping `XDevPlatform\ChatXdk\Chat` (offline-testable, no network)
- `src/MultiUser.php` — `SharedPublicKeys` (TTL cache) and `UserChats` (one chat per signed-in user)
- `src/XApi.php` — minimal cURL client for `/2/chat/*` and `/2/users/{id}/public_keys`
- `src/Bot.php` — poll/reply loop
- `bin/run` — CLI entrypoint
- `tests/ChatCoreTest.php` — offline unit tests (no credentials needed)

## Run offline tests

From the repo root (or `examples/`):

```bash
cd examples && make test-php
```

Or directly:

```bash
cargo build -p chat-xdk-ffi --release
CHAT_XDK_LIB_PATH="$PWD/target/release" php -d ffi.enable=true examples/php/tests/ChatCoreTest.php
```

## Run the bot live

Copy `.env.example` to `.env`, set `X_ACCESS_TOKEN`, `X_USER_ID`, `X_PRIVATE_KEYS_B64`, and `X_SIGNING_KEY_VERSION`, then run:

```bash
CHAT_XDK_LIB_PATH="$PWD/target/release" php -d ffi.enable=true examples/php/bin/run
```
