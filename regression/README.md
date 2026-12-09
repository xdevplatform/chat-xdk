# chat-xdk Version-Bump Regression Suite

Deterministic regression verification for `chat-xdk` version bumps across every
shipped binding (Rust core, C ABI, Python, JS browser + Node server, Go, .NET,
JVM, Ruby) in both direct mode and connected-app mode.

## Quick start

```bash
# Full hermetic regression check between two git refs (offline):
./regression/bin/regression run --from v0.8.0 --to v0.8.1

# Check current working tree against the latest release tag:
./regression/bin/regression run --from v0.8.1 --to WORKTREE

# Include headless KMP JVM peer interop and live staging1 verification:
./regression/bin/regression run --from v0.8.0 --to WORKTREE --kmp-peer --live staging1

# Prove PASS / WARN / FAIL classification on synthetic & historical fixtures:
./regression/bin/regression self-test
```

## Verdicts & exit codes

| Verdict | Exit code | Meaning |
|---------|-----------|---------|
| `PASS`  | `0` | Backwards-compatible bump: plain version bump is safe. |
| `WARN`  | `2` | Non-breaking upgrade that requires a caller code change (new required param, deprecation, changed default, raised runtime floor, or doc lint warning). |
| `FAIL`  | `1` | Breaking change: removed/renamed public API, signature change, wire/signature payload drift, cross-version or cross-binding interop failure, security invariant violation, or failing test. |

## Layers

1. **API surface diff (`api_surface_diff`)** — Extracts deterministic public API
   snapshots across all 9 surfaces directly from git refs and diffs `--from` vs
   `--to` for breaking (`FAIL`) and code-change-required (`WARN`) changes.
2. **Cross-binding parity (`binding_parity`)** — Verifies every binding exposes
   the full core operation set, browser JS never exposes private-key export/import,
   and public symbols stay clean.
3. **Developer doc lint (`doc_lint`)** — Checks developer-facing READMEs, API
   docs, and examples for clean terminology and repository hygiene.
4. **Golden crypto, canonical signatures & functional matrix (`golden_and_functional`)**
   — Fixed-key hermetic Rust suite covering ECIES, XSalsa20-Poly1305,
   `crypto_secretstream_xchacha20poly1305`, HKDF message/attachment keys,
   byte-for-byte canonical signature payloads (v6–v11), v0.5.x wire
   compatibility, direct + connected-app 1:1 flows, sends, 1:1 actions,
   groups, history/webhook decryption, and security invariants.
5. **Cross-version interop (`cross_version_interop`)** — Builds probes against
   `--from` and `--to` and runs bidirectional interop (direct + connected-app,
   v0 + v1 sends).
6. **Cross-binding execution parity (`binding_exec_parity`)** — Drives every
   available binding runtime and cross-verifies each binding's produced bundle
   with every other binding.
7. **Headless KMP JVM peer (`--kmp-peer`)** — Compiles and runs the KMP shared
   crypto module headless on JVM 11+ for bidirectional ECIES, secretbox,
   secretstream, HKDF, and ECDSA verification.
8. **Live staging1 (`--live staging1`)** — Runs deterministic, idempotent
   end-to-end checks against staging1 (hard-pinned to staging1; never writes
   to production).
