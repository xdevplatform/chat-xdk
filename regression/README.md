# chat-xdk Version-Bump Regression Suite

Deterministic regression verification for `chat-xdk` version bumps across every
shipped binding (Rust core, C ABI, Python, JS browser + Node server, Go, .NET,
JVM, Ruby) in both direct mode and connected-app mode.

## How it works

The suite is split into two layers behind one CLI (`./regression/bin/regression`):

### 1. Hermetic layer (offline, runs in CI on every PR)

Runs with fixed keys, frozen vectors, and no network access:

- **API surface diff (`api_surface_diff`)** — Extracts public API snapshots across
  all 9 shipped surfaces directly from git refs (`--from` vs `--to`), checking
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
  available binding runtime (all 7 in CI) and cross-verifies each binding's
  produced interop bundle with every other binding.
- **Headless KMP JVM peer (`--kmp-peer`, optional)** — Compiles and runs a local
  KMP shared crypto checkout headless on JVM 11+ for bidirectional ECIES,
  secretbox, secretstream, HKDF, and ECDSA verification.

### 2. Live non-production layer (`--live <env>`, optional)

Runs end-to-end against a configured non-production API environment using real
test accounts in **both direct mode and connected-app mode**:

- Covers 1:1 and group lifecycle, key changes and rotations, text/UTF-16/media/
  reply/reaction/edit sends, all 1:1 and group actions, and expected-400 negative
  cases, with deterministic teardown.
- **Recipient-side cryptographic verification**: HTTP 200/201 is not enough for
  key changes or sends — a cold-start direct-mode recipient fetches `/keys` and
  `/events` and strictly verifies signatures with `reject_unverified = true`. A
  dropped key or unverifiable signature is always `FAIL`.
- Refuses production writes (`--live prod` or missing non-production routing
  config is rejected before any HTTP call).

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
  `regression/chat_xdk_regression/live_staging1.py` (declares expected HTTP
  statuses, deliberate protocol rejections, and recipient-verification
  requirements for every 1:1 and group case in both modes; real backend failures
  always report as `FAIL` with their trace ID).
- **Local environment config** (never committed):
  `~/.config/chat-xdk-regression/<env>.json` (or `CHAT_XDK_LIVE_CONFIG`).

## Quick start

```bash
# Hermetic regression check between two git refs (offline):
./regression/bin/regression run --from v0.8.0 --to v0.8.1

# Check working tree against the latest release tag:
./regression/bin/regression run --from v0.8.1 --to WORKTREE

# Run with optional headless KMP JVM peer and live non-production layer:
./regression/bin/regression run --from v0.8.1 --to WORKTREE --kmp-peer --live staging1

# Self-test proving PASS / WARN / FAIL classification on synthetic, historical, and live-table fixtures:
./regression/bin/regression self-test
```
