"""CLI orchestrator for the chat-xdk version-bump regression test system.

Commands:
  regression run --from <old ref> --to <new ref> [options]
  regression self-test [--json]
  regression snapshot --ref <ref>
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from .api_surface import diff_snapshots, extract_snapshot
from .binding_exec import (
    run_binding_parity_execution,
    verify_binding_against_bundles,
    write_binding_bundles,
)
from .binding_parity import check_binding_parity
from .cross_version import run_cross_version_interop
from .doc_lint import lint_docs
from .kmp_peer import run_kmp_peer
from .live_api import run_live_suite
from .models import CheckResult, Finding, RegressionReport, Verdict, verdict_from_findings
from .self_test import run_self_tests


def _repo_root() -> Path:
    return Path(__file__).resolve().parent.parent.parent


def _resolve_sha(repo_root: Path, ref: str) -> str:
    if ref == "WORKTREE":
        proc = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=repo_root, capture_output=True, text=True)
        return f"WORKTREE({proc.stdout.strip()})"
    proc = subprocess.run(["git", "rev-parse", "--short", ref], cwd=repo_root, capture_output=True, text=True)
    return proc.stdout.strip() if proc.returncode == 0 else ref


def _run_rust_regression_suite(repo_root: Path) -> tuple[list[Finding], dict[str, Any]]:
    env = os.environ.copy()
    env["CHAT_XDK_API_BASE_URL"] = "http://127.0.0.1:9/"
    manifest = repo_root / "regression" / "rust-suite" / "Cargo.toml"
    proc = subprocess.run(
        ["cargo", "test", "--manifest-path", str(manifest)],
        cwd=repo_root,
        env=env,
        capture_output=True,
        text=True,
    )
    findings: list[Finding] = []
    if proc.returncode != 0:
        findings.append(
            Finding(
                severity=Verdict.FAIL,
                category="golden_and_functional",
                binding="rust",
                code="RUST_REGRESSION_TEST_FAILED",
                message=(proc.stderr or proc.stdout)[-2500:],
            )
        )
    passed = sum(
        int(m)
        for line in proc.stdout.splitlines()
        if "test result: ok." in line
        for m in [line.split("ok. ")[1].split(" passed")[0]]
        if m.isdigit()
    )
    return findings, {"tests_passed": passed}


def _format_text_report(report: RegressionReport) -> str:
    lines = [
        "=" * 76,
        f"chat-xdk Regression Report  |  {report.from_ref} ({report.from_sha}) -> {report.to_ref} ({report.to_sha})",
        "=" * 76,
        "",
    ]
    for chk in report.checks:
        tag = f"[{chk.verdict.value:4s}]"
        lines.append(f"{tag} {chk.name:<28s} ({chk.duration_ms:>6d} ms)  {chk.summary}")
        for f in chk.findings:
            sym = f" [{f.symbol}]" if f.symbol else ""
            lines.append(f"         {f.severity.value} ({f.binding}) {f.code}{sym}: {f.message}")
    lines.extend(
        [
            "",
            "-" * 76,
            f"FINAL VERDICT: {report.verdict.value}  (total {report.duration_ms} ms, exit code {report.verdict.exit_code})",
            "-" * 76,
        ]
    )
    return "\n".join(lines)


def _cmd_run(args: argparse.Namespace) -> int:
    repo_root = _repo_root()
    cache_dir = repo_root / ".regression-cache"
    cache_dir.mkdir(parents=True, exist_ok=True)

    t_start = time.monotonic()
    checks: list[CheckResult] = []

    # 1. API surface snapshot & diff (--from -> --to)
    t0 = time.monotonic()
    old_snap = extract_snapshot(repo_root, args.from_ref)
    new_snap = extract_snapshot(repo_root, args.to_ref)
    api_findings = diff_snapshots(old_snap, new_snap)
    api_verdict = verdict_from_findings(api_findings)
    checks.append(
        CheckResult(
            name="api_surface_diff",
            verdict=api_verdict,
            duration_ms=int((time.monotonic() - t0) * 1000),
            summary=(
                f"{len(old_snap['bindings'])} bindings compared, {len(api_findings)} finding(s)"
            ),
            findings=api_findings,
        )
    )

    # 2. Cross-binding parity & symmetry
    t0 = time.monotonic()
    parity_findings = check_binding_parity(new_snap)
    checks.append(
        CheckResult(
            name="binding_parity",
            verdict=verdict_from_findings(parity_findings),
            duration_ms=int((time.monotonic() - t0) * 1000),
            summary=f"All {len(new_snap['bindings'])} surfaces checked, {len(parity_findings)} finding(s)",
            findings=parity_findings,
        )
    )

    # 3. Developer docs & repo hygiene lint
    t0 = time.monotonic()
    doc_findings = lint_docs(repo_root)
    checks.append(
        CheckResult(
            name="doc_lint",
            verdict=verdict_from_findings(doc_findings),
            duration_ms=int((time.monotonic() - t0) * 1000),
            summary=f"{len(doc_findings)} finding(s)",
            findings=doc_findings,
        )
    )

    # 4. Hermetic Rust golden crypto, canonical signatures, direct+connected-app matrix, invariants
    if not args.api_only:
        t0 = time.monotonic()
        rust_findings, rust_metrics = _run_rust_regression_suite(repo_root)
        checks.append(
            CheckResult(
                name="golden_and_functional",
                verdict=verdict_from_findings(rust_findings),
                duration_ms=int((time.monotonic() - t0) * 1000),
                summary=f"{rust_metrics['tests_passed']} Rust regression suites passed",
                findings=rust_findings,
                metrics=rust_metrics,
            )
        )

    # 5. Cross-version bidirectional interop (--from <-> --to)
    if not args.api_only and not args.skip_interop:
        t0 = time.monotonic()
        cv_findings, cv_meta = run_cross_version_interop(repo_root, args.from_ref, args.to_ref, cache_dir)
        checks.append(
            CheckResult(
                name="cross_version_interop",
                verdict=verdict_from_findings(cv_findings),
                duration_ms=int((time.monotonic() - t0) * 1000),
                summary=f"{cv_meta.get('from_version')} <-> {cv_meta.get('to_version')} ({cv_meta.get('mode')})",
                findings=cv_findings,
                metrics=cv_meta,
            )
        )

    # 6. Cross-binding runtime parity & bundle cross-verification
    if not args.api_only and not args.skip_binding_exec:
        t0 = time.monotonic()
        requested = [b.strip() for b in args.bindings.split(",") if b.strip()] if args.bindings else None
        be_findings, be_meta = run_binding_parity_execution(repo_root, requested)
        checks.append(
            CheckResult(
                name="binding_exec_parity",
                verdict=verdict_from_findings(be_findings),
                duration_ms=int((time.monotonic() - t0) * 1000),
                summary=(
                    f"executed={be_meta['executed']} "
                    f"pairs={be_meta['cross_binding_pairs_verified']} "
                    f"skipped={list(be_meta['skipped'].keys())}"
                ),
                findings=be_findings,
                metrics=be_meta,
            )
        )

    # 7. Headless x-android KMP JVM peer (optional)
    if args.kmp_peer:
        t0 = time.monotonic()
        x_android = Path(args.x_android_path).expanduser().resolve() if args.x_android_path else None
        kmp_findings, kmp_meta = run_kmp_peer(repo_root, cache_dir, x_android)
        checks.append(
            CheckResult(
                name="x_android_kmp_peer",
                verdict=verdict_from_findings(kmp_findings),
                duration_ms=int((time.monotonic() - t0) * 1000),
                summary=f"status={kmp_meta.get('status')} commit={kmp_meta.get('x_android_commit', '-')}",
                findings=kmp_findings,
                metrics=kmp_meta,
            )
        )

    # 8. Live X API layer (optional)
    if args.live:
        t0 = time.monotonic()
        live_req = (
            [b.strip() for b in args.live_bindings.split(",") if b.strip()]
            if args.live_bindings and args.live_bindings.strip().lower() != "all"
            else None
        )
        live_findings, live_meta = run_live_suite(
            repo_root,
            cli_headers=args.headers,
            base_url_override=args.api_base_url,
            requested_bindings=live_req,
        )
        b_summary = ", ".join(
            f"{b}={info.get('passed', 0)}/{info.get('total', 0)}"
            for b, info in (live_meta.get("bindings") or {}).items()
        )
        checks.append(
            CheckResult(
                name="live_api",
                verdict=verdict_from_findings(live_findings),
                duration_ms=int((time.monotonic() - t0) * 1000),
                summary=(
                    f"status={live_meta.get('status')} "
                    f"passed={live_meta.get('cases_passed', 0)}/{live_meta.get('cases_total', 0)} "
                    f"failed={live_meta.get('cases_failed', 0)}"
                    + (f" [{b_summary}]" if b_summary else "")
                ),
                findings=live_findings,
                metrics=live_meta,
            )
        )

    overall = Verdict.PASS
    for chk in checks:
        overall = overall.combine(chk.verdict)

    report = RegressionReport(
        from_ref=args.from_ref,
        to_ref=args.to_ref,
        from_sha=_resolve_sha(repo_root, args.from_ref),
        to_sha=_resolve_sha(repo_root, args.to_ref),
        verdict=overall,
        checks=checks,
        duration_ms=int((time.monotonic() - t_start) * 1000),
    )

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(_format_text_report(report))

    return overall.exit_code


def _cmd_self_test(args: argparse.Namespace) -> int:
    repo_root = _repo_root()
    findings, results = run_self_tests(repo_root)
    verdict = verdict_from_findings(findings)
    if args.json:
        print(json.dumps({"verdict": verdict.value, "cases": results, "findings": [f.to_dict() for f in findings]}, indent=2))
    else:
        print("=" * 76)
        print("chat-xdk Regression Self-Test (PASS / WARN / FAIL proof fixtures)")
        print("=" * 76)
        for r in results:
            mark = "OK  " if r["ok"] else "FAIL"
            print(f"[{mark}] {r['id']:<48s} expected={r['expected']:<4s} actual={r['actual']:<4s} codes={r['codes']}")
        print("-" * 76)
        print(f"SELF-TEST VERDICT: {verdict.value}")
    return verdict.exit_code


def _cmd_snapshot(args: argparse.Namespace) -> int:
    snap = extract_snapshot(_repo_root(), args.ref)
    print(json.dumps(snap, indent=2))
    return 0


def _cmd_write_bundles(args: argparse.Namespace) -> int:
    repo_root = _repo_root()
    requested = [b.strip() for b in args.bindings.split(",") if b.strip()] if args.bindings else None
    findings, meta = write_binding_bundles(repo_root, Path(args.out), requested)
    verdict = verdict_from_findings(findings)
    print(json.dumps({"verdict": verdict.value, **meta, "findings": [f.to_dict() for f in findings]}, indent=2))
    return verdict.exit_code


def _cmd_verify_binding(args: argparse.Namespace) -> int:
    repo_root = _repo_root()
    findings, meta = verify_binding_against_bundles(repo_root, args.binding, Path(args.bundles_dir))
    verdict = verdict_from_findings(findings)
    print(json.dumps({"verdict": verdict.value, **meta, "findings": [f.to_dict() for f in findings]}, indent=2))
    return verdict.exit_code


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="regression",
        description="Deterministic version-bump regression test system for chat-xdk.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="Run the regression test suite between two refs")
    p_run.add_argument("--from", dest="from_ref", required=True, help="Baseline git tag or ref (e.g. v0.8.0)")
    p_run.add_argument("--to", dest="to_ref", default="WORKTREE", help="Target git ref or WORKTREE (default: WORKTREE)")
    p_run.add_argument("--live", action="store_true", help="Run live E2E layer against the X API")
    p_run.add_argument("--live-bindings", default=None, help="Comma-separated bindings for --live (default: all available — rust,python,js_node,js_browser,go,php,jvm,dotnet,ruby)")
    p_run.add_argument("--header", dest="headers", action="append", default=[], help="Extra HTTP header ('Name: value') sent on every live API call (repeatable)")
    p_run.add_argument("--api-base-url", default=None, help="Optional base URL override for live API calls (default: CHAT_XDK_API_BASE_URL or https://api.x.com)")
    p_run.add_argument("--kmp-peer", action="store_true", help="Run headless x-android KMP JVM peer interop")
    p_run.add_argument("--x-android-path", default=None, help="Path to local x-android checkout (default: ../x-android)")
    p_run.add_argument("--bindings", default=None, help="Comma-separated subset of bindings to execute (rust,python,js,go,php,jvm,dotnet,ruby)")
    p_run.add_argument("--skip-interop", action="store_true", help="Skip cross-version worktree interop build/run")
    p_run.add_argument("--skip-binding-exec", action="store_true", help="Skip live binding runtime parity execution")
    p_run.add_argument("--api-only", action="store_true", help="Run only API surface diff, binding parity, and doc lint")
    p_run.add_argument("--json", action="store_true", help="Output structured JSON report")
    p_run.set_defaults(func=_cmd_run)

    p_self = sub.add_parser("self-test", help="Prove PASS/WARN/FAIL classification on synthetic and historical cases")
    p_self.add_argument("--json", action="store_true", help="Output structured JSON report")
    p_self.set_defaults(func=_cmd_self_test)

    p_snap = sub.add_parser("snapshot", help="Dump extracted API surface JSON for a git ref")
    p_snap.add_argument("--ref", default="WORKTREE", help="Git ref or WORKTREE")
    p_snap.set_defaults(func=_cmd_snapshot)

    p_wb = sub.add_parser("write-bundles", help="Produce one interop bundle per binding into a directory")
    p_wb.add_argument("--out", required=True, help="Output directory for bundle_<binding>.json files")
    p_wb.add_argument("--bindings", default=None, help="Optional comma-separated binding list")
    p_wb.set_defaults(func=_cmd_write_bundles)

    p_vb = sub.add_parser("verify-binding", help="Verify all interop bundles in a directory with one binding and run its native suite")
    p_vb.add_argument("--binding", required=True, help="Binding name (rust,python,js,go,php,jvm,dotnet,ruby)")
    p_vb.add_argument("--bundles-dir", required=True, help="Directory containing bundle_*.json files")
    p_vb.set_defaults(func=_cmd_verify_binding)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
