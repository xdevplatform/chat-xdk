# chat-xdk Version-Bump Regression Suite

Deterministic regression verification for `chat-xdk` version bumps across every
shipped binding (Rust core, C ABI, Python, JS browser + Node server, Go, .NET,
JVM, Ruby, PHP) in both direct mode and connected-app mode.

## How it works

The suite is split into two layers behind one CLI (`./regression/bin/regression`):

### 1. Hermetic layer (offline, runs in CI on every PR)

Runs with fixed keys, frozen vectors, and no network access:

- **API surface diff (`api_surface_diff`)** — Extracts public API snapshots across
  all 10 shipped surfaces directly from git refs (`--from` vs `--to`), checking
  methods, parameters, return types, structs/fields, enums, defaults,
  deprecations, runtime floors, unified version lockstep, and the browser JS
  no-private-key-export rule.
- **Cross-binding parity (`binding_parity`)** — Dynamically verifies that every
  public operation on Rust core is surfaced symmetrically across every binding
  with clean public naming.
- **Developer doc & hygiene lint (`doc_lint`)** — Checks developer-facing READMEs,
  API docs, and examples for clean terminology (`user` for connected accounts,
  no brand names, protocol internals confined to `docs/CRYPTO.md`, no tracked
  secrets or `.env` files).
- **Golden crypto, canonical signatures & functional matrix
  (`golden_and_functional`)** — Hermetic Rust suite (`regression/rust-suite/`)
  verifying ECIES, XSalsa20-Poly1305, `crypto_secretstream_xchacha20poly1305`,
  HKDF message/attachment keys, byte-for-byte canonical signature payloads
  (v6–v11), v0.5.x wire compatibility, direct + connected-app 1:1 and group
  flows, all sends and actions, history/webhook decryption, and security
  invariants (`reject_unverified` default, downgrade protection, redaction).
- **Bidirectional cross-version interop (`cross_version_interop`)** — Builds
  probes against `--from` and `--to` and runs bidirectional interop (old -> new
  and new -> old, direct + connected-app, v0 + v1 sends).
- **Cross-binding runtime parity (`binding_exec_parity`)** — Drives every
  available binding runtime (all 8 in CI: Rust, Python, JS browser + Node
  server, Go, PHP, JVM, .NET, Ruby) via `regression/bindings/*_parity.*` so each
  produces an interop bundle and verifies every other binding's bundle (up to
  8x8 = 64 cross-verification pairs), alongside each binding's native test suite.
- **Headless KMP JVM peer (`--kmp-peer`, optional)** — Compiles and runs a local
  KMP shared crypto checkout headless on JVM 11+ for bidirectional ECIES,
  secretbox, secretstream, HKDF, and ECDSA verification.

### 2. Live X API layer (`--live`, optional)

Runs end-to-end against the X API (default base URL `https://api.x.com`,
overrideable via `CHAT_XDK_API_BASE_URL` or `--api-base-url`) using real test
accounts in **both direct mode and connected-app mode**, sequentially across
every binding (`rust`, `python`, `js_node`, `js_browser`, `go`, `php`, `jvm`,
`dotnet`, `ruby`; filterable via `--live-bindings`):

- **Symmetric coverage across bindings**: Each binding runs its own `live-worker`
  process against the same declarative expected-behavior table covering 1:1 and
  group lifecycle, key changes and rotations, text/UTF-16/media/reply/reaction/
  edit sends, all 1:1 and group actions, and expected-400 negative cases.
  Browser JS (`js_browser`, which intentionally omits `importKeys`/`exportKeys`)
  verifies that invariant, runs the connected-app 1:1 and group cases using
  ephemeral `generateKeypairs()`, and proves `reject_unverified = true` against
  real live events.
- **Rate-limit hygiene & deterministic teardown**: Each binding uses one
  dedicated 1:1 conversation and deletes its temporary group in teardown. With
  the optional 5-account pool (`CHAT_XDK_LIVE_BOT_POOL_JSON`), all 9 bindings
  receive pairwise-disjoint 1:1 conversations (5 accounts yield 10 unique pairs
  for 9 bindings) so GitHub Actions runs **one check per binding in parallel**
  (`hermetic parity (<binding>)` for all 8 bindings; `live X API (<binding>)`
  for all 9 bindings).
- **Recipient-side cryptographic verification**: HTTP 200/201 is not enough for
  key changes or sends — a cold-start direct-mode recipient fetches `/keys` and
  `/events` and strictly verifies signatures with `reject_unverified = true`,
  plus an explicit `reject_unverified` check proves unverified live events are
  rejected when signing keys are absent. A dropped key or unverifiable signature
  always reports as `FAIL` with its trace ID.
- **Extra headers hook**: Pass repeatable `--header 'Name: value'` flags or set
  `CHAT_XDK_REGRESSION_EXTRA_HEADERS` (JSON object or newline/semicolon-separated
  `Name: value` lines) to attach custom HTTP headers to every live API call.

### Live credentials

Provide credentials via generic environment variables (or a local JSON file via
`CHAT_XDK_LIVE_CONFIG`, defaulting to `~/.config/chat-xdk-regression/live.json`):

- Pre-registered X Chat keypairs (3 test accounts: `peer`, `grp`, `enr`):
  `CHAT_XDK_LIVE_{PEER,GRP,ENR}_KEYS_B64` and `CHAT_XDK_LIVE_{PEER,GRP,ENR}_KEY_VERSION`
- Authentication — either:
  - Non-expiring bearer tokens: `CHAT_XDK_LIVE_{PEER,GRP,ENR}_TOKEN`, or
  - OAuth 2.0 refresh tokens (exchanged on each run at `POST /2/oauth2/token`):
    `CHAT_XDK_LIVE_OAUTH2_CLIENT_ID` (plus optional `CHAT_XDK_LIVE_OAUTH2_CLIENT_SECRET`),
    `CHAT_XDK_LIVE_{PEER,GRP,ENR}_REFRESH_TOKEN`, and in CI `CHAT_XDK_LIVE_SECRET_SYNC_TOKEN`
    (to persist rotated refresh tokens back to repository secrets under a serialized `concurrency` group).
- Optional: `CHAT_XDK_LIVE_CLIENT_APP_ID`, `CHAT_XDK_LIVE_APP_ALLOWLISTED`,
  `CHAT_XDK_LIVE_APP_OWNER_JSON`, `CHAT_XDK_LIVE_PROXY`, `CHAT_XDK_API_BASE_URL`,
  `CHAT_XDK_REGRESSION_EXTRA_HEADERS`

### How `PASS` / `WARN` / `FAIL` is decided

| Verdict | Exit code | Meaning |
|---------|-----------|---------|
| `PASS` | `0` | Backwards-compatible bump: plain version bump is safe (all hermetic checks pass; in live mode, every case matches the expected-behavior table). |
| `WARN` | `2` | Non-breaking upgrade requiring a caller code change (new required param/field, new deprecation, changed non-security default, raised runtime floor, or doc lint warning). |
| `FAIL` | `1` | Breaking change or genuine failure (removed/renamed public API, signature change, browser key-export leak, weakened `reject_unverified`, version mismatch, wire/signature drift, interop failure, recipient key drop, or unexpected live HTTP status). |

### Where the expectation tables & fixtures live

- **Hermetic golden crypto & canonical signature payloads**:
  `regression/fixtures/golden_vectors.json`
- **Synthetic PASS / WARN / FAIL API diff fixtures**:
  `regression/fixtures/synthetic_api_diffs.json`
- **Declarative live expected-behavior table**:
  `build_expected_behavior_table()` in
  `regression/chat_xdk_regression/live_api.py` (declares expected HTTP statuses,
  deliberate protocol rejections, and recipient-verification requirements for
  every 1:1 and group case in both modes; real backend failures always report as
  `FAIL` with their trace ID). A case can also name one `ramping_rejection`: a
  400 the X API is rolling out sender by sender, which passes alongside the
  expected statuses, so the result does not depend on which test account a
  binding sends from. Connected-app group archive and unarchive name one.

## Quick start

```bash
# Hermetic regression check between two git refs (offline):
./regression/bin/regression run --from v0.8.0 --to v0.8.1

# Check working tree against the latest release tag:
./regression/bin/regression run --from v0.8.1 --to WORKTREE

# Run with optional headless KMP JVM peer and live X API layer (all bindings):
./regression/bin/regression run --from v0.8.1 --to WORKTREE --kmp-peer --live

# Run live X API layer for a subset of bindings:
./regression/bin/regression run --from v0.8.1 --to WORKTREE --api-only --live --live-bindings rust,python,js_node,go,php,jvm,dotnet,ruby,js_browser

# Self-test proving PASS / WARN / FAIL classification on synthetic, historical, and live-table fixtures:
./regression/bin/regression self-test
```
