"""Self-test suite proving PASS, WARN, and FAIL verdicts on synthetic & historical cases."""

from __future__ import annotations

import copy
import email.message
import importlib.util
import io
import json
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .api_surface import diff_snapshots, extract_snapshot
from .live_api import (
    _compute_retry_delay,
    _open_json_with_retry,
    build_expected_behavior_table,
    evaluate_live_observations,
    parse_extra_headers,
)
from .models import Finding, Verdict, verdict_from_findings


class _FakeHttpResponse:
    def __init__(self, status: int, body: bytes, headers: dict[str, str] | None = None) -> None:
        self.status = status
        self._body = body
        self.headers = email.message.Message()
        for k, v in (headers or {}).items():
            self.headers[k] = v

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> "_FakeHttpResponse":
        return self

    def __exit__(self, *args: object) -> None:
        return None


class _FakeOpener:
    def __init__(self, outcomes: list[Any]) -> None:
        self._outcomes = list(outcomes)
        self.calls = 0

    def open(self, req: urllib.request.Request, timeout: float = 20.0) -> _FakeHttpResponse:
        self.calls += 1
        item = self._outcomes.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item


def _http_err(code: int, body: bytes = b"{}", headers: dict[str, str] | None = None) -> urllib.error.HTTPError:
    hdrs = email.message.Message()
    for k, v in (headers or {}).items():
        hdrs[k] = v
    return urllib.error.HTTPError("https://api.x.com/2/test", code, "err", hdrs, io.BytesIO(body))


def _load_live_runner_module(repo_root: Path) -> Any:
    path = repo_root / "regression" / "bindings" / "live_runner.py"
    spec = importlib.util.spec_from_file_location("chat_xdk_live_runner_selftest", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run_live_retry_self_tests(repo_root: Path) -> tuple[list[Finding], list[dict[str, Any]]]:
    findings: list[Finding] = []
    results: list[dict[str, Any]] = []
    lr = _load_live_runner_module(repo_root)

    def record(case_id: str, ok: bool, detail: str = "") -> None:
        results.append(
            {
                "id": case_id,
                "expected": "PASS",
                "actual": "PASS" if ok else "FAIL",
                "codes": [] if ok else ["LIVE_RETRY_SELF_TEST_FAILED"],
                "ok": ok,
                "description": detail or case_id,
            }
        )
        if not ok:
            findings.append(
                Finding(
                    severity=Verdict.FAIL,
                    category="self_test",
                    binding="live",
                    code="LIVE_RETRY_SELF_TEST_FAILED",
                    symbol=case_id,
                    message=f"Live retry self-test '{case_id}' failed: {detail}",
                )
            )

    # 1. Retry delay respects x-rate-limit-reset and retry-after
    d_reset = _compute_retry_delay(
        0, 429, {"x-rate-limit-reset": "1012"}, now_fn=lambda: 1000.0, jitter_fn=lambda: 0.0
    )
    d_after = _compute_retry_delay(
        0, 429, {"Retry-After": "7"}, now_fn=lambda: 1000.0, jitter_fn=lambda: 0.0
    )
    record("live-retry-delay-headers", abs(d_reset - 12.5) < 0.01 and abs(d_after - 7.0) < 0.01, f"reset={d_reset}, after={d_after}")

    # 2. _open_json_with_retry recovers from 429 + 503 + URLError and does not retry 401
    slept: list[float] = []
    opener = _FakeOpener(
        [
            _http_err(429, headers={"x-rate-limit-reset": "1002"}),
            _http_err(503),
            urllib.error.URLError("reset"),
            _FakeHttpResponse(200, b'{"data":{"id":"42"}}'),
        ]
    )
    st, doc = _open_json_with_retry(
        opener,  # type: ignore[arg-type]
        lambda: urllib.request.Request("https://api.x.com/2/users/me"),
        max_attempts=5,
        sleep_fn=slept.append,
    )
    opener_401 = _FakeOpener([_http_err(401, b'{"detail":"unauthorized"}')])
    st401, _ = _open_json_with_retry(
        opener_401,  # type: ignore[arg-type]
        lambda: urllib.request.Request("https://api.x.com/2/users/me"),
        max_attempts=5,
        sleep_fn=slept.append,
    )
    record(
        "live-api-open-json-retries",
        st == 200 and doc.get("data", {}).get("id") == "42" and opener.calls == 4 and st401 == 401 and opener_401.calls == 1,
        f"st={st} calls={opener.calls} st401={st401} calls401={opener_401.calls}",
    )

    # 3. ApiClient.call retries GET 500/503/URLError, does not retry POST 500, and returns status=0 on exhausted transport errors
    client_get = lr.ApiClient(
        "https://api.x.com",
        {},
        "",
        max_attempts=4,
        sleep_fn=lambda _: None,
        opener=_FakeOpener([_http_err(500), urllib.error.URLError("blip"), _FakeHttpResponse(200, b'{"data":[]}')]),
    )
    r_get = client_get.call("tok", "GET", "/2/chat/features")
    post_opener = _FakeOpener([_http_err(500, b'{"detail":"boom"}')])
    client_post = lr.ApiClient("https://api.x.com", {}, "", max_attempts=4, sleep_fn=lambda _: None, opener=post_opener)
    r_post = client_post.call("tok", "POST", "/2/chat/conversations/1-2/messages", {"text": "hi"})
    net_client = lr.ApiClient(
        "https://api.x.com",
        {},
        "",
        max_attempts=2,
        sleep_fn=lambda _: None,
        opener=_FakeOpener([urllib.error.URLError("down1"), urllib.error.URLError("down2")]),
    )
    r_net = net_client.call("tok", "GET", "/2/chat/features")
    record(
        "live-runner-api-client-retries",
        r_get["ok"] and r_get["status"] == 200 and r_post["status"] == 500 and post_opener.calls == 1 and r_net["status"] == 0 and not r_net["ok"],
        f"get={r_get['status']} post_calls={post_opener.calls} net={r_net['status']}",
    )

    # 4. _fetch_public_keys retries transient partial key response until all users resolve
    pk_client = lr.ApiClient(
        "https://api.x.com",
        {},
        "",
        max_attempts=2,
        sleep_fn=lambda _: None,
        opener=_FakeOpener(
            [
                _FakeHttpResponse(200, b'{"data":[{"user_id":"1"}]}'),
                _FakeHttpResponse(200, b'{"data":[{"user_id":"1"},{"user_id":"2"}]}'),
            ]
        ),
    )
    r_pk, by_user = lr._fetch_public_keys(pk_client, "tok", ["1", "2"], tries=3, delay_s=0.0)
    record(
        "live-runner-fetch-public-keys-retries-partial",
        r_pk["ok"] and set(by_user.keys()) == {"1", "2"},
        f"keys={sorted(by_user.keys())}",
    )

    # 5. _verify_recipient_keys retries 404 when retry_404=True and fails fast when False
    class _FakeWorker:
        def call(self, op: str, **kwargs: Any) -> dict[str, Any]:
            if op == "create_chat":
                return {"chat_id": "c1"}
            if op == "decrypt_events":
                return {"conversation_keys": {"keys": {"v1": "k"}}, "unverified_key_changes": {}, "undecryptable_key_changes": {}, "errors": {}}
            return {}

    op_404_retry = _FakeOpener([_http_err(404, b'{"detail":"Not Found"}'), _FakeHttpResponse(200, b'{"data":[{"encoded_event":"abc"}]}')])
    c_404_retry = lr.ApiClient("https://api.x.com", {}, "", max_attempts=1, sleep_fn=lambda _: None, opener=op_404_retry)
    _, ok_retry, note_retry = lr._verify_recipient_keys(
        c_404_retry, _FakeWorker(), "tok", "2", "kv", "priv", {}, "g1", expected_key_version="v1", tries=3, delay_s=0.0, retry_404=True
    )
    op_404_fail = _FakeOpener([_http_err(404, b'{"detail":"Not Found"}'), _FakeHttpResponse(200, b'{"data":[{"encoded_event":"abc"}]}')])
    c_404_fail = lr.ApiClient("https://api.x.com", {}, "", max_attempts=1, sleep_fn=lambda _: None, opener=op_404_fail)
    _, ok_fail, _ = lr._verify_recipient_keys(
        c_404_fail, _FakeWorker(), "tok", "2", "kv", "priv", {}, "g1", expected_key_version="v1", tries=3, delay_s=0.0, retry_404=False
    )
    record(
        "live-runner-verify-keys-404-propagation",
        ok_retry and op_404_retry.calls == 2 and (not ok_fail) and op_404_fail.calls == 1,
        f"ok_retry={ok_retry} calls_retry={op_404_retry.calls} ok_fail={ok_fail} calls_fail={op_404_fail.calls} note={note_retry}",
    )

    return findings, results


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

    # Declarative live expected-behavior evaluator self-tests:
    # 1) deliberate expected-400 -> PASS
    # 2) HTTP 201 with recipient keyDropped -> FAIL (LIVE_RECIPIENT_VERIFY_FAILED)
    # 3) unexpected HTTP 503 on expected-400 -> FAIL (LIVE_UNEXPECTED_RESPONSE)
    table = build_expected_behavior_table(app_allowlisted=False)
    live_cases = [
        (
            "live-table-deliberate-400-passes",
            [{"case_id": "connected_app.1on1.self_dm_archive_rejected", "status": 400, "trace_id": "t1", "api_error": True, "recipient_verified": None, "note": "rejected"}],
            Verdict.PASS,
            [],
        ),
        (
            "live-table-201-with-recipient-key-dropped-fails",
            [{"case_id": "direct.group.create", "status": 201, "trace_id": "t2", "api_error": False, "recipient_verified": False, "note": "keyDropped"}],
            Verdict.FAIL,
            ["LIVE_RECIPIENT_VERIFY_FAILED"],
        ),
        (
            "live-table-connected-app-group-create-201-fails",
            [{"case_id": "connected_app.group.create", "status": 201, "trace_id": "t2b", "api_error": False, "recipient_verified": True, "note": "unexpectedly accepted"}],
            Verdict.FAIL,
            ["LIVE_UNEXPECTED_RESPONSE"],
        ),
        (
            "live-table-503-instead-of-expected-400-fails",
            [{"case_id": "connected_app.1on1.archive", "status": 503, "trace_id": "t3", "api_error": True, "recipient_verified": None, "note": "Service Unavailable"}],
            Verdict.FAIL,
            ["LIVE_UNEXPECTED_RESPONSE"],
        ),
        (
            "live-table-connected-app-group-archive-400-invalid-sig-passes",
            [{"case_id": "connected_app.group.archive", "status": 400, "trace_id": "t4", "api_error": True, "recipient_verified": None, "note": "Invalid action signature"}],
            Verdict.PASS,
            [],
        ),
        (
            "live-table-connected-app-group-archive-200-fails",
            [{"case_id": "connected_app.group.archive", "status": 200, "trace_id": "t5", "api_error": False, "recipient_verified": None, "note": ""}],
            Verdict.FAIL,
            ["LIVE_UNEXPECTED_RESPONSE"],
        ),
        (
            "live-table-connected-app-group-unarchive-400-wrong-msg-fails",
            [{"case_id": "connected_app.group.unarchive", "status": 400, "trace_id": "t6", "api_error": True, "recipient_verified": None, "note": "Other error"}],
            Verdict.FAIL,
            ["LIVE_UNEXPECTED_RESPONSE"],
        ),
    ]
    for cid, obs_list, exp_v, exp_codes in live_cases:
        lf, _ = evaluate_live_observations(obs_list, table)
        act_v = verdict_from_findings(lf)
        act_codes = sorted({f.code for f in lf})
        ok = act_v == exp_v and all(c in act_codes for c in exp_codes)
        results.append({"id": cid, "expected": exp_v.value, "actual": act_v.value, "codes": act_codes, "ok": ok, "description": cid})
        if not ok:
            findings.append(
                Finding(
                    severity=Verdict.FAIL,
                    category="self_test",
                    binding="live",
                    code="LIVE_EVAL_SELF_TEST_MISMATCH",
                    symbol=cid,
                    message=f"Live table self-test '{cid}' expected {exp_v.value} ({exp_codes}), got {act_v.value} ({act_codes})",
                )
            )

    retry_findings, retry_results = _run_live_retry_self_tests(repo_root)
    findings.extend(retry_findings)
    results.extend(retry_results)

    return findings, results
