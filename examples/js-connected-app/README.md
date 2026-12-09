# chat-xdk example: connected app (JavaScript / WASM)

A minimal **connected app**: a service that reads and answers a user's 1:1 X
Chat messages after the user authorizes it through OAuth, without ever
holding the user's private keys or PIN. It shows the whole loop:

1. **App keypair** — generate the app owner's X Chat keys and register the
   public key on the app owner's account.
2. **Receive** — a webhook receiver for X Activity API `chat.received` events,
   with the CRC and request-signature checks X requires.
3. **Decrypt** — the SDK unwraps the app's own copy of the conversation key
   (the copy every client wraps to the app's key on a 1:1 key change) and
   decrypts and verifies the message.
4. **Reply** — the app encrypts a threaded reply, signed as the connected app
   for the user, and posts it with the user's token.

The SDK calls are the ones in [Connected apps](../../docs/API.md#connected-apps).

## Layout

| File | Purpose |
|------|---------|
| [`src/connected-app.mjs`](src/connected-app.mjs) | Everything that touches the WASM binding, plus the CRC and signature checks. No network calls. |
| [`src/app.mjs`](src/app.mjs) | The X API calls (plain `fetch`), the webhook server, and the `keys` / `subscribe` / `serve` commands. |
| [`test/connected-app.test.mjs`](test/connected-app.test.mjs) | Offline test of the whole loop on the real binding (no mocks of the SDK). |

## How a connected app gets its key copy

- The app's keys are the **app owner's** X Chat keys: the X account that owns
  the app registers them once with `POST /2/users/{appOwnerId}/public_keys`.
- When a user authorizes the app (OAuth 2.0 with `dm.read` and `dm.write`), X
  lists the app under that user's `connected_apps` in
  `GET /2/users/{id}/public_keys`, with the app owner's public key.
- Each client that starts or rotates a 1:1 with that user wraps a copy of the
  conversation key to that public key (`connected_app_conversation_keys`).
  The `chat.received` payload carries the key change as
  `conversation_key_change_event`, and `decryptEventsAsync` on the app's chat
  unwraps the copy with the app owner's identity key.
- The app's chat is in connected-app mode (`setIdentity({ userId: appOwnerId,
  signingKeyVersion, clientAppId })`), so a reply is signed by the app for the
  user who authorized it, and recipients verify it as that user's.

Connected-app key copies (`connected_app_conversation_keys`) are wrapped for
non-self 1:1 encrypted conversations only (not groups or self-DMs), so the
subscription asks for direct conversations only.

## Prerequisites

- Node.js 18+.
- The WASM package from this repo: `npm run build` (runs `make wasm` at the
  repo root; needs Rust and [`wasm-pack`](https://rustwasm.github.io/wasm-pack/),
  see the [JS example](../js/README.md#prerequisites)). The example imports
  `@xdevplatform/chat-xdk-server` from `crates/wasm/js-server` by relative
  path. In your own project, `npm install @xdevplatform/chat-xdk-server` and
  import from the package instead.
- No runtime npm dependencies. `npm install` only adds TypeScript for
  `npm run typecheck`.

## Test it (offline, no credentials)

```bash
npm run build          # once per Rust change
npm test               # node --test
npm install            # once, for the typecheck
npm run typecheck      # tsc --checkJs against the SDK's .d.ts files
```

The test generates the peer's, the connected user's and the app owner's keys,
lists the app under the connected user's `connected_apps`, has the peer start
the 1:1 and send a message, and delivers it to the webhook server as a signed
`chat.received`. It checks that the app decrypts it with its key copy, replies
once (not again on a redelivery), and that the peer verifies the reply as the
connected user's. It also checks that without the app's copy nothing decrypts,
that unsigned or wrongly signed deliveries are rejected, and the CRC answers.

## Set it up against the X API

Copy `.env.example` to `.env` and fill it in as you go. Never commit `.env`.

| Variable | Used by | What it is |
|----------|---------|------------|
| `CLIENT_APP_ID` | `serve` | The app's numeric client application id (Developer Portal). |
| `APP_OWNER_USER_ID` | `keys --register`, `serve` | The X account that owns the app. |
| `APP_OWNER_PRIVATE_KEYS_B64` | `serve` | The app owner's private key blob, as `npm run keys` prints it. |
| `APP_OWNER_KEY_VERSION` | `serve` | The `public_key_version` X returned when the key was registered. |
| `APP_OWNER_ACCESS_TOKEN` | `keys --register` | OAuth 2.0 user token for the app owner's account. |
| `X_CLIENT_SECRET` | `serve` | The app's OAuth 2.0 client secret (CRC and signature checks). |
| `CONNECTED_USER_ID` | `subscribe`, `serve` | The user who authorized the app; read from `/2/users/me` when blank. |
| `CONNECTED_USER_ACCESS_TOKEN` | `subscribe`, `serve` | That user's OAuth 2.0 token (`dm.read`, `dm.write`; plus `users.read` and `tweet.read` to leave the id blank). |
| `X_WEBHOOK_ID` | `subscribe` | The id `POST /2/webhooks` returned. |
| `PORT`, `DRY_RUN` | `serve` | Port of `/webhook` (default 8080); `1` to log replies instead of sending them. |

1. **Register the app owner's key** (once; the endpoint allows only a few
   writes per 24 hours):

   ```bash
   npm run keys -- --register    # needs APP_OWNER_USER_ID + APP_OWNER_ACCESS_TOKEN
   ```

   It prints `APP_OWNER_PRIVATE_KEYS_B64` and `APP_OWNER_KEY_VERSION`; move
   them to your secret store. `npm run keys` without `--register` prints the
   registration body for you to POST yourself.

2. **Have the user authorize the app** with OAuth 2.0 (`dm.read`, `dm.write`)
   and keep their access token as `CONNECTED_USER_ACCESS_TOKEN`. Check that
   `GET /2/users/{CONNECTED_USER_ID}/public_keys` now lists your app under
   `connected_apps`.

3. **Run the receiver** behind a public HTTPS URL that forwards to `/webhook`:

   ```bash
   npm start          # or: npm run dry-run, to decrypt and log replies without sending
   ```

4. **Register the webhook** with the app's OAuth 2.0 app-only bearer token. X
   sends a CRC to the URL right away, which the receiver answers:

   ```bash
   curl -X POST https://api.x.com/2/webhooks \
     -H "Authorization: Bearer $X_BEARER_TOKEN" -H "Content-Type: application/json" \
     -d '{"url": "https://your-host.example/webhook"}'
   ```

   Put the returned `id` in `X_WEBHOOK_ID`.

5. **Subscribe** the webhook to the user's direct `chat.received` events (with
   the user's token):

   ```bash
   npm run subscribe
   ```

6. Send the connected user a message from another account. The receiver logs
   `reply_sent`, and the other account sees the reply from the connected user.

### Activity stream instead of a webhook

`GET /2/activity/stream` (app bearer token) delivers the same events without
a public URL. Each event's `data` goes to `app.handleActivity(data)` as it is;
there is no CRC or signature header on the stream. Every open stream for an
app receives every event, so run one consumer.

## What this example leaves out

- **One connected user.** One connected-app chat serves every user who
  authorized the app; a real service keeps one OAuth token per user and picks
  it by the event's `filter.user_id`.
- **Send recovery.** When a send fails because a key changed, call
  `recoverSendAsync` (see [Connected apps](../../docs/API.md#connected-apps))
  and retry.
- **Durable dedup.** Deliveries (`event_uuid`) and messages (the signed
  message id) are deduplicated in memory only.
- **Actions.** Read receipts (`prepareMarkConversationReadAsync`) and other 1:1
  actions (`prepareMessageDeleteAsync`, `prepareConversationArchiveAsync`,
  `prepareConversationDeleteAsync`, `prepareMessageTtlChangeAsync`,
  `prepareMessageTtlRemoveAsync`, `prepareScreenCaptureAsync`,
  `prepareConversationMuteAsync`) are not wired in this minimal bot; see
  [Connected apps](../../docs/API.md#connected-apps) for how to call them.

## License

MIT
