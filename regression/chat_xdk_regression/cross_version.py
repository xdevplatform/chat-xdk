"""Bidirectional cross-version interop runner (--from <-> --to).

Checks out each git ref into a cached worktree, builds a thin Rust probe against
that ref's `crates/core`, and runs bidirectional interop (direct mode and
connected-app mode, both v0 and v1 sends):
- OLD (--from) produces bundles -> NEW (--to) verifies every event & file.
- NEW (--to) produces bundles -> OLD (--from) verifies every event & file.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from .models import Finding, Verdict


def _resolve_sha(repo_root: Path, ref: str) -> str:
    if ref == "WORKTREE":
        return "WORKTREE"
    proc = subprocess.run(
        ["git", "rev-parse", ref],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _read_core_version(worktree: Path) -> tuple[int, int, int]:
    cargo = (worktree / "Cargo.toml").read_text(encoding="utf-8")
    m = re.search(r'(?m)^version\s*=\s*"(\d+)\.(\d+)\.(\d+)', cargo)
    if not m:
        return (0, 0, 0)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def _ensure_worktree(repo_root: Path, cache_dir: Path, ref: str, sha: str) -> Path:
    if ref == "WORKTREE":
        return repo_root
    wt_parent = cache_dir / "worktrees"
    wt_parent.mkdir(parents=True, exist_ok=True)

    # Ensure sibling `juicebox-sdk` exists next to worktrees because Cargo.toml uses `../juicebox-sdk`.
    sibling_jb = repo_root.parent / "juicebox-sdk"
    wt_jb = wt_parent / "juicebox-sdk"
    if sibling_jb.exists() and not wt_jb.exists():
        wt_jb.symlink_to(sibling_jb)

    wt_dir = wt_parent / sha[:12]
    if wt_dir.exists() and (wt_dir / "Cargo.toml").exists():
        return wt_dir

    if wt_dir.exists():
        shutil.rmtree(wt_dir, ignore_errors=True)
    subprocess.run(
        ["git", "worktree", "add", "--detach", "--force", str(wt_dir), sha],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=True,
    )
    return wt_dir


def _build_probe_for_ref(
    repo_root: Path,
    cache_dir: Path,
    ref_label: str,
    sha: str,
    worktree: Path,
) -> Path:
    """Compile the interop_tool binary against `worktree/crates/core`."""
    ver = _read_core_version(worktree)
    probe_dir = cache_dir / "probes" / sha[:12]
    src_dir = probe_dir / "src"
    bin_dir = src_dir / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)

    # Copy lib.rs and interop_tool.rs from the current repo's regression/rust-suite.
    suite_root = repo_root / "regression" / "rust-suite"
    shutil.copy2(suite_root / "src" / "lib.rs", src_dir / "lib.rs")
    shutil.copy2(suite_root / "src" / "bin" / "interop_tool.rs", bin_dir / "interop_tool.rs")

    core_path = (worktree / "crates" / "core").resolve()
    cargo_toml = f"""[workspace]

[package]
name = "chat-xdk-regression-suite"
version = "0.1.0"
edition = "2021"
publish = false

[dependencies]
chat-xdk-core = {{ path = "{core_path}", default-features = false }}
base64 = "0.22"
hex = "0.4"
serde = {{ version = "1.0", features = ["derive"] }}
serde_json = "1.0"
sha2 = "0.10"
"""
    (probe_dir / "Cargo.toml").write_text(cargo_toml, encoding="utf-8")

    # Copy lockfile from worktree if present to keep offline builds deterministic and fast.
    if (worktree / "Cargo.lock").exists() and not (probe_dir / "Cargo.lock").exists():
        shutil.copy2(worktree / "Cargo.lock", probe_dir / "Cargo.lock")

    env = os.environ.copy()
    env["CHAT_XDK_API_BASE_URL"] = "http://127.0.0.1:9/"
    # Share one target directory across probes so common crates compile only once.
    target_dir = cache_dir / "probe-target"
    env["CARGO_TARGET_DIR"] = str(target_dir)

    proc = subprocess.run(
        ["cargo", "build", "--manifest-path", str(probe_dir / "Cargo.toml"), "--bin", "interop_tool"],
        cwd=probe_dir,
        env=env,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Failed to build interop probe for {ref_label} (v{ver[0]}.{ver[1]}.{ver[2]}):\n"
            f"{proc.stderr[-2500:]}"
        )

    out_bin = probe_dir / "interop_tool_bin"
    shutil.copy2(target_dir / "debug" / "interop_tool", out_bin)
    return out_bin


def run_cross_version_interop(
    repo_root: Path,
    from_ref: str,
    to_ref: str,
    cache_dir: Path,
) -> tuple[list[Finding], dict[str, str]]:
    """Run bidirectional old <-> new interop for direct + connected-app, v0 + v1."""
    findings: list[Finding] = []
    meta: dict[str, str] = {}

    from_sha = _resolve_sha(repo_root, from_ref)
    to_sha = _resolve_sha(repo_root, to_ref)
    meta["from_sha"] = from_sha
    meta["to_sha"] = to_sha

    from_wt = _ensure_worktree(repo_root, cache_dir, from_ref, from_sha)
    to_wt = _ensure_worktree(repo_root, cache_dir, to_ref, to_sha)

    from_ver = _read_core_version(from_wt)
    to_ver = _read_core_version(to_wt)
    meta["from_version"] = f"{from_ver[0]}.{from_ver[1]}.{from_ver[2]}"
    meta["to_version"] = f"{to_ver[0]}.{to_ver[1]}.{to_ver[2]}"

    # Full connected-app + direct interop probe targets 0.8.0+; older 0.7.x tags are
    # covered by the frozen v0.5.x & sdk_vectors compatibility tests plus API diffing.
    if from_ver < (0, 8, 0):
        meta["mode"] = "pre-0.8.0-compat-only"
        return findings, meta

    try:
        old_bin = _build_probe_for_ref(repo_root, cache_dir, from_ref, from_sha, from_wt)
        new_bin = _build_probe_for_ref(repo_root, cache_dir, to_ref, to_sha, to_wt)
    except Exception as exc:
        findings.append(
            Finding(
                severity=Verdict.FAIL,
                category="cross_version_interop",
                binding="rust",
                code="INTEROP_PROBE_BUILD_FAILED",
                message=str(exc),
            )
        )
        return findings, meta

    env = os.environ.copy()
    env["CHAT_XDK_API_BASE_URL"] = "http://127.0.0.1:9/"

    with tempfile.TemporaryDirectory(prefix="chat-xdk-interop-") as tmp:
        tmp_path = Path(tmp)
        for v1_flag, label in (([], "v0"), (["--v1"], "v1")):
            old_bundle = tmp_path / f"old_{label}.json"
            new_bundle = tmp_path / f"new_{label}.json"

            # 1. OLD produces -> NEW verifies
            steps = [
                (f"OLD({from_ref}) produce {label}", [str(old_bin), "write", str(old_bundle), "--producer", f"{from_ref}-{label}", *v1_flag]),
                (f"NEW({to_ref}) verify OLD({from_ref}) {label}", [str(new_bin), "verify", str(old_bundle)]),
                (f"NEW({to_ref}) produce {label}", [str(new_bin), "write", str(new_bundle), "--producer", f"{to_ref}-{label}", *v1_flag]),
                (f"OLD({from_ref}) verify NEW({to_ref}) {label}", [str(old_bin), "verify", str(new_bundle)]),
            ]
            for step_name, cmd in steps:
                proc = subprocess.run(cmd, env=env, capture_output=True, text=True)
                if proc.returncode != 0:
                    findings.append(
                        Finding(
                            severity=Verdict.FAIL,
                            category="cross_version_interop",
                            binding="rust",
                            code="CROSS_VERSION_INTEROP_BREAK",
                            symbol=step_name,
                            message=f"{step_name} failed:\n{(proc.stderr or proc.stdout)[-1500:]}",
                        )
                    )

    meta["mode"] = "bidirectional-direct-and-connected-app-v0-v1"
    return findings, meta
