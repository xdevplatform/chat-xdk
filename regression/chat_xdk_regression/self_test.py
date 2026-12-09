"""Self-test suite proving PASS, WARN, and FAIL verdicts on synthetic & historical cases."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from .api_surface import diff_snapshots, extract_snapshot
from .models import Finding, Verdict, verdict_from_findings


def _apply_mutation(snap: dict[str, Any], mut: dict[str, Any]) -> None:
    b = snap["bindings"][mut["binding"]]
    op = mut["op"]
    if op == "add_method":
        b["methods"][mut["symbol"]] = mut["value"]
    elif op == "remove_method":
        b["methods"].pop(mut["symbol"], None)
    elif op == "set_return_type":
        b["methods"][mut["symbol"]]["return"] = mut["value"]
    elif op == "add_field":
        b["types"][mut["type"]]["fields"][mut["field"]] = mut["value"]
    elif op == "add_deprecation":
        if mut["symbol"] not in b["deprecated"]:
            b["deprecated"].append(mut["symbol"])
    elif op == "set_default":
        b["defaults"][mut["key"]] = mut["value"]
    elif op == "set_floor":
        b["floor"] = mut["value"]
    else:
        raise ValueError(f"Unknown mutation op: {op}")


def run_self_tests(repo_root: Path) -> tuple[list[Finding], list[dict[str, Any]]]:
    """Run all synthetic PASS/WARN/FAIL fixtures plus real historical v0.7.2 -> v0.7.3 proof."""
    findings: list[Finding] = []
    results: list[dict[str, Any]] = []

    base_snap = extract_snapshot(repo_root, "WORKTREE")
    fixture_path = repo_root / "regression" / "fixtures" / "synthetic_api_diffs.json"
    fixtures = json.loads(fixture_path.read_text(encoding="utf-8"))

    for case in fixtures["cases"]:
        mutated = copy.deepcopy(base_snap)
        for mut in case["mutations"]:
            _apply_mutation(mutated, mut)
        case_findings = diff_snapshots(base_snap, mutated)
        actual = verdict_from_findings(case_findings)
        expected = Verdict(case["expected_verdict"])
        actual_codes = sorted({f.code for f in case_findings})
        expected_codes = sorted(case.get("expected_codes", []))

        ok = actual == expected and all(c in actual_codes for c in expected_codes)
        results.append(
            {
                "id": case["id"],
                "expected": expected.value,
                "actual": actual.value,
                "codes": actual_codes,
                "ok": ok,
                "description": case["description"],
            }
        )
        if not ok:
            findings.append(
                Finding(
                    severity=Verdict.FAIL,
                    category="self_test",
                    binding="all",
                    code="SELF_TEST_MISMATCH",
                    symbol=case["id"],
                    message=(
                        f"Self-test '{case['id']}' expected {expected.value} ({expected_codes}), "
                        f"got {actual.value} ({actual_codes})"
                    ),
                )
            )

    # Real historical breaking case: v0.7.2 -> v0.7.3 (removed importKeys/exportKeys from JS browser package).
    s72 = extract_snapshot(repo_root, "v0.7.2")
    s73 = extract_snapshot(repo_root, "v0.7.3")
    hist_findings = diff_snapshots(s72, s73)
    hist_verdict = verdict_from_findings(hist_findings)
    hist_codes = sorted({f.code for f in hist_findings})
    hist_ok = hist_verdict == Verdict.FAIL and "SYMBOL_REMOVED" in hist_codes
    results.append(
        {
            "id": "historical-v0.7.2-to-v0.7.3-browser-export-removal",
            "expected": "FAIL",
            "actual": hist_verdict.value,
            "codes": hist_codes,
            "ok": hist_ok,
            "description": "Real git tag diff v0.7.2 -> v0.7.3 removing importKeys/exportKeys from JS browser package.",
        }
    )
    if not hist_ok:
        findings.append(
            Finding(
                severity=Verdict.FAIL,
                category="self_test",
                binding="js_browser",
                code="HISTORICAL_CASE_MISMATCH",
                symbol="v0.7.2..v0.7.3",
                message=f"Expected FAIL with SYMBOL_REMOVED for v0.7.2 -> v0.7.3, got {hist_verdict.value} ({hist_codes})",
            )
        )

    return findings, results
