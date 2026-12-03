# chat-xdk Ruby example bot

A small encrypted X Chat echo bot built on the `chat_xdk` Ruby binding.

## Structure

- `lib/chat_core.rb` — crypto core wrapping `ChatXdk::Chat` (offline-testable, no network)
- `lib/multi_user.rb` — `SharedPublicKeys` (process-wide TTL cache with in-flight deduplication) and `UserChats` (one chat per signed-in user)
- `lib/x_api.rb` — minimal `Net::HTTP` client for `/2/chat/*` and `/2/users/{id}/public_keys`
- `lib/bot.rb` — poll/reply loop
- `bin/run` — CLI entrypoint
- `test/chat_core_test.rb` — offline unit tests (no credentials needed)

## Run offline tests

From the repo root (or `examples/`):

```bash
cd examples && make test-ruby
```

Or directly:

```bash
cargo build -p chat-xdk-ffi --release
cd examples/ruby
CHAT_XDK_LIB_PATH=../../target/release bundle exec rake test
```

## Run the bot live

Copy `.env.example` to `.env`, set `X_ACCESS_TOKEN`, `X_USER_ID`,
`X_PRIVATE_KEYS_B64`, and `X_SIGNING_KEY_VERSION`, then run:

```bash
cd examples/ruby
CHAT_XDK_LIB_PATH=../../target/release bundle exec ruby bin/run
```
