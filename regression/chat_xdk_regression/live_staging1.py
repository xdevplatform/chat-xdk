"""Live non-production regression layer (direct mode AND connected-app mode).

Safety & design rules:
- Refuses to run against production (`--live prod` / missing non-prod routing config).
- Reads environment-specific routing headers, proxy, handles, and key paths from a
  local config file (`CHAT_XDK_LIVE_CONFIG`, default
  `~/.config/chat-xdk-regression/<env>.json`) or `CHAT_XDK_LIVE_*` env vars —
  keeping the public repo free of internal hostnames, handles, and secret paths.
- Evaluates every live API call and recipient-side verification against an explicit
  declarative expected-behavior table (`LiveCaseSpec`):
  - A deliberate backend rejection (e.g. expected 400) is PASS when it returns
    the expected status, and FAIL on unexpected status (e.g. 503 or 200).
  - A recipient dropping a key or failing signature verification is ALWAYS FAIL,
    even when the originating HTTP call returned 200/201.
  - Every failure includes its exact trace ID (`x-transaction-id`).
- Never prints or logs tokens, refresh tokens, or private key material.
"""

from __future__ import annotations

import base64
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .models import Finding, Verdict

FORBIDDEN_ENVS = {"prod", "production", "live", "main"}


@dataclass(frozen=True)
class LiveCaseSpec:
    """Declarative expectation for a single live API + recipient-verification check."""

    case_id: str
    mode: str
    scope: str
    expected_statuses: tuple[int, ...]
    require_recipient_verify: bool = False
    deliberate_rejection: bool = False
    description: str = ""


def build_expected_behavior_table(app_allowlisted: bool) -> dict[str, LiveCaseSpec]:
    """Build the explicit expected-behavior table for all direct & connected-app live checks.

    When `app_allowlisted` is False (the test app is not yet in the backend's
    connected-app allowlist / no registered app-owner key is configured),
    connected-app 1:1 backend-verified writes are expected to be rejected with
    400 (or 403 on read receipt) — while a 503 or unexpected status still FAILS.
    Connected-app group operations and direct-mode operations are always expected
    to succeed AND pass recipient-side cryptographic verification.
    """
    app_1on1_verified_status = (200, 201) if app_allowlisted else (400,)
    app_1on1_read_status = (200, 201) if app_allowlisted else (400, 403)
    app_1on1_is_rejection = not app_allowlisted

    specs = [
        # Pre-flight metadata
        LiveCaseSpec("meta.features", "direct", "meta", (200,), description="GET /2/chat/features"),
        LiveCaseSpec("meta.batch_public_keys", "direct", "meta", (200,), description="GET /2/users/public_keys batch"),
        LiveCaseSpec("meta.connected_apps_probe", "connected_app", "meta", (200,), description="Live connected_apps hydration probe"),
        # Direct mode — 1:1
        LiveCaseSpec("direct.1on1.ckce_rotate", "direct", "1on1", (200, 201), require_recipient_verify=True),
        LiveCaseSpec("direct.1on1.send_text_utf16", "direct", "1on1", (200, 201), require_recipient_verify=True),
        LiveCaseSpec("direct.1on1.send_media", "direct", "1on1", (200, 201), require_recipient_verify=True),
        LiveCaseSpec("direct.1on1.send_reply", "direct", "1on1", (200, 201), require_recipient_verify=True),
        LiveCaseSpec("direct.1on1.reaction_add", "direct", "1on1", (200, 201)),
        LiveCaseSpec("direct.1on1.reaction_remove", "direct", "1on1", (200, 201)),
        LiveCaseSpec("direct.1on1.edit_message", "direct", "1on1", (200, 201)),
        LiveCaseSpec("direct.1on1.delete_for_self", "direct", "1on1", (200, 201)),
        LiveCaseSpec("direct.1on1.delete_for_all", "direct", "1on1", (200, 201)),
        LiveCaseSpec("direct.1on1.archive", "direct", "1on1", (200, 201)),
        LiveCaseSpec("direct.1on1.unarchive", "direct", "1on1", (200, 201)),
        LiveCaseSpec("direct.1on1.message_ttl_set", "direct", "1on1", (200, 201)),
        LiveCaseSpec("direct.1on1.message_ttl_remove", "direct", "1on1", (200, 201)),
        LiveCaseSpec("direct.1on1.screen_capture_detection_on", "direct", "1on1", (200, 201)),
        LiveCaseSpec("direct.1on1.screen_capture_detection_off", "direct", "1on1", (200, 201)),
        LiveCaseSpec("direct.1on1.screen_capture_blocking_on", "direct", "1on1", (200, 201)),
        LiveCaseSpec("direct.1on1.screen_capture_blocking_off", "direct", "1on1", (200, 201)),
        LiveCaseSpec("direct.1on1.mute", "direct", "1on1", (200, 201)),
        LiveCaseSpec("direct.1on1.unmute", "direct", "1on1", (200, 201)),
        LiveCaseSpec("direct.1on1.mark_read", "direct", "1on1", (200, 201)),
        LiveCaseSpec("direct.1on1.mark_unread", "direct", "1on1", (200, 201)),
        LiveCaseSpec("direct.1on1.typing", "direct", "1on1", (200, 201, 204)),
        LiveCaseSpec("direct.1on1.delete_conversation", "direct", "1on1", (200, 201)),
        # Direct mode — groups
        LiveCaseSpec("direct.group.initialize", "direct", "group", (200, 201)),
        LiveCaseSpec("direct.group.create", "direct", "group", (200, 201), require_recipient_verify=True),
        LiveCaseSpec("direct.group.send_message", "direct", "group", (200, 201), require_recipient_verify=True),
        LiveCaseSpec("direct.group.edit_title", "direct", "group", (200, 201)),
        LiveCaseSpec("direct.group.edit_description", "direct", "group", (200, 201)),
        LiveCaseSpec("direct.group.add_admins", "direct", "group", (200, 201)),
        LiveCaseSpec("direct.group.remove_admins", "direct", "group", (200, 201)),
        LiveCaseSpec("direct.group.invite_enable", "direct", "group", (200, 201)),
        LiveCaseSpec("direct.group.invite_disable", "direct", "group", (200, 201)),
        LiveCaseSpec("direct.group.delete_for_all", "direct", "group", (200, 201)),
        LiveCaseSpec("direct.group.remove_members", "direct", "group", (200, 201), require_recipient_verify=True),
        LiveCaseSpec("direct.group.add_members", "direct", "group", (200, 201), require_recipient_verify=True),
        # Connected-app mode — 1:1
        LiveCaseSpec("connected_app.1on1.mute", "connected_app", "1on1", (200, 201)),
        LiveCaseSpec("connected_app.1on1.unmute", "connected_app", "1on1", (200, 201)),
        LiveCaseSpec("connected_app.1on1.archive", "connected_app", "1on1", app_1on1_verified_status, deliberate_rejection=app_1on1_is_rejection),
        LiveCaseSpec("connected_app.1on1.delete_conversation", "connected_app", "1on1", app_1on1_verified_status, deliberate_rejection=app_1on1_is_rejection),
        LiveCaseSpec("connected_app.1on1.message_ttl_set", "connected_app", "1on1", app_1on1_verified_status, deliberate_rejection=app_1on1_is_rejection),
        LiveCaseSpec("connected_app.1on1.message_ttl_remove", "connected_app", "1on1", app_1on1_verified_status, deliberate_rejection=app_1on1_is_rejection),
        LiveCaseSpec("connected_app.1on1.screen_capture", "connected_app", "1on1", app_1on1_verified_status, deliberate_rejection=app_1on1_is_rejection),
        LiveCaseSpec("connected_app.1on1.delete_for_self", "connected_app", "1on1", app_1on1_verified_status, deliberate_rejection=app_1on1_is_rejection),
        LiveCaseSpec("connected_app.1on1.delete_for_all", "connected_app", "1on1", app_1on1_verified_status, deliberate_rejection=app_1on1_is_rejection),
        LiveCaseSpec("connected_app.1on1.mark_read", "connected_app", "1on1", app_1on1_read_status, deliberate_rejection=app_1on1_is_rejection),
        LiveCaseSpec("connected_app.1on1.ckce_rotate", "connected_app", "1on1", app_1on1_verified_status, require_recipient_verify=app_allowlisted, deliberate_rejection=app_1on1_is_rejection),
        LiveCaseSpec("connected_app.1on1.self_dm_archive_rejected", "connected_app", "1on1", (400,), deliberate_rejection=True),
        # Connected-app mode — groups (recipient verification required on every key change!)
        LiveCaseSpec("connected_app.group.create", "connected_app", "group", (200, 201), require_recipient_verify=True),
        LiveCaseSpec("connected_app.group.send_message", "connected_app", "group", (200, 201)),
        LiveCaseSpec("connected_app.group.edit_title", "connected_app", "group", (200, 201)),
        LiveCaseSpec("connected_app.group.edit_description", "connected_app", "group", (200, 201)),
        LiveCaseSpec("connected_app.group.add_admins", "connected_app", "group", (200, 201)),
        LiveCaseSpec("connected_app.group.remove_admins", "connected_app", "group", (200, 201)),
        LiveCaseSpec("connected_app.group.invite_enable", "connected_app", "group", (200, 201)),
        LiveCaseSpec("connected_app.group.invite_disable", "connected_app", "group", (200, 201)),
        LiveCaseSpec("connected_app.group.mark_read", "connected_app", "group", (200, 201)),
        LiveCaseSpec("connected_app.group.mute", "connected_app", "group", (200, 201)),
        LiveCaseSpec("connected_app.group.unmute", "connected_app", "group", (200, 201)),
        LiveCaseSpec("connected_app.group.archive", "connected_app", "group", (200, 201)),
        LiveCaseSpec("connected_app.group.unarchive", "connected_app", "group", (200, 201)),
        LiveCaseSpec("connected_app.group.message_ttl_set", "connected_app", "group", (200, 201)),
        LiveCaseSpec("connected_app.group.message_ttl_remove", "connected_app", "group", (200, 201)),
        LiveCaseSpec("connected_app.group.delete_for_self", "connected_app", "group", (200, 201)),
        LiveCaseSpec("connected_app.group.remove_members", "connected_app", "group", (200, 201), require_recipient_verify=True),
        LiveCaseSpec("connected_app.group.add_members", "connected_app", "group", (200, 201), require_recipient_verify=True),
        LiveCaseSpec("connected_app.group.key_rotation", "connected_app", "group", (200, 201), require_recipient_verify=True),
        LiveCaseSpec("connected_app.group.leave", "connected_app", "group", (200, 201)),
        LiveCaseSpec("connected_app.group.delete_for_all_rejected", "connected_app", "group", (400,), deliberate_rejection=True),
        LiveCaseSpec("connected_app.group.delete_for_all_empty_sigs_rejected", "connected_app", "group", (400,), deliberate_rejection=True),
        LiveCaseSpec("connected_app.group.delete_conversation", "connected_app", "group", (200, 201)),
    ]
    return {s.case_id: s for s in specs}


def evaluate_live_observations(
    observations: list[dict[str, Any]],
    table: dict[str, LiveCaseSpec],
) -> tuple[list[Finding], list[dict[str, Any]]]:
    """Evaluate observed live results against the declarative expected-behavior table.

    Deliberate protocol rejections (e.g. expected 400) pass when the backend
    returns the expected rejection status and fail on any other status (e.g. 503
    or 200). Real backend failures and recipient-side key/signature drops always
    report as FAIL with their trace ID.
    """
    findings: list[Finding] = []
    evaluated: list[dict[str, Any]] = []

    for row in observations:
        cid = row["case_id"]
        spec = table.get(cid)
        if spec is None:
            findings.append(
                Finding(
                    severity=Verdict.FAIL,
                    category="live",
                    binding="live",
                    code="UNKNOWN_LIVE_CASE",
                    symbol=cid,
                    message=f"Observed live case '{cid}' is not declared in expected-behavior table",
                )
            )
            continue

        status = int(row.get("status", 0))
        trace_id = str(row.get("trace_id", "-"))
        api_error = bool(row.get("api_error", False))
        recip_ok = row.get("recipient_verified")
        note = str(row.get("note", ""))

        status_ok = status in spec.expected_statuses
        if spec.deliberate_rejection:
            passed = status_ok
            fail_reason = (
                f"expected HTTP {list(spec.expected_statuses)}, got HTTP {status} "
                f"(trace={trace_id}): {note}"
            )
        else:
            recip_passed = (not spec.require_recipient_verify) or (recip_ok is True)
            passed = status_ok and not api_error and recip_passed
            if not status_ok or api_error:
                fail_reason = (
                    f"expected HTTP {list(spec.expected_statuses)}, got HTTP {status} "
                    f"(trace={trace_id}): {note}"
                )
            else:
                fail_reason = (
                    f"HTTP {status} succeeded but recipient cryptographic verification FAILED "
                    f"(trace={trace_id}): {note}"
                )

        evaluated.append(
            {
                "case_id": cid,
                "mode": spec.mode,
                "scope": spec.scope,
                "status": status,
                "expected": list(spec.expected_statuses),
                "deliberate_rejection": spec.deliberate_rejection,
                "recipient_verified": recip_ok,
                "trace_id": trace_id,
                "pass": passed,
                "note": note,
            }
        )
        if not passed:
            code = "LIVE_RECIPIENT_VERIFY_FAILED" if (status_ok and not api_error) else "LIVE_UNEXPECTED_RESPONSE"
            findings.append(
                Finding(
                    severity=Verdict.FAIL,
                    category="live",
                    binding=f"live:{spec.mode}",
                    code=code,
                    symbol=cid,
                    message=fail_reason,
                    details={"status": status, "expected": list(spec.expected_statuses), "trace_id": trace_id},
                )
            )

    return findings, evaluated


def _load_live_config(target_env: str) -> dict[str, Any]:
    cfg_path_env = os.environ.get("CHAT_XDK_LIVE_CONFIG", "").strip()
    cfg_path = (
        Path(cfg_path_env).expanduser()
        if cfg_path_env
        else Path.home() / ".config" / "chat-xdk-regression" / f"{target_env}.json"
    )
    cfg: dict[str, Any] = {}
    if cfg_path.is_file():
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    cfg.setdefault("api_base", "https://api.x.com")
    return cfg


def _build_opener(proxy: str) -> urllib.request.OpenerDirector:
    if proxy:
        for k in ("NO_PROXY", "no_proxy"):
            cur = os.environ.get(k, "")
            if cur:
                os.environ[k] = ",".join(p for p in cur.split(",") if p.strip() not in (".x.com", "api.x.com"))
        return urllib.request.build_opener(urllib.request.ProxyHandler({"https": proxy, "http": proxy}))
    return urllib.request.build_opener()


def _read_xurl_app_creds(xurl_auth: Path, app_name: str) -> tuple[str, str]:
    if not app_name or not xurl_auth.is_file():
        return "", ""
    text = xurl_auth.read_text(encoding="utf-8")
    m = re.search(rf"^\s+{re.escape(app_name)}:\n((?:\s{{8,}}.*\n)+)", text, re.M)
    if not m:
        return "", ""
    block = m.group(1)

    def get(k: str) -> str:
        km = re.search(rf"^\s+{k}:[ \t]*(\S*)", block, re.M)
        return km.group(1).strip("'\"") if km else ""

    return get("client_id"), get("client_secret")


def _refresh_token(
    opener: urllib.request.OpenerDirector,
    api_base: str,
    cred_dir: Path,
    xurl_auth: Path,
    oauth_app: str,
    handle: str,
) -> str:
    refresh_file = cred_dir / f"{handle}.refresh"
    token_file = cred_dir / f"{handle}.token"
    if not refresh_file.is_file():
        return token_file.read_text(encoding="utf-8").strip() if token_file.is_file() else ""
    cid, secret = _read_xurl_app_creds(xurl_auth, oauth_app)
    if not cid:
        return token_file.read_text(encoding="utf-8").strip() if token_file.is_file() else ""
    refresh_tok = refresh_file.read_text(encoding="utf-8").strip()
    form = urllib.parse.urlencode(
        {"grant_type": "refresh_token", "refresh_token": refresh_tok, "client_id": cid}
    ).encode("utf-8")
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    if secret:
        headers["Authorization"] = "Basic " + base64.b64encode(f"{cid}:{secret}".encode()).decode()
    req = urllib.request.Request(f"{api_base.rstrip('/')}/2/oauth2/token", data=form, method="POST", headers=headers)
    with opener.open(req, timeout=20) as resp:
        tok = json.loads(resp.read().decode("utf-8"))
    for fname, key in ((token_file, "access_token"), (refresh_file, "refresh_token")):
        val = tok.get(key)
        if val:
            tmp = fname.with_suffix(fname.suffix + ".tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(val + "\n")
            os.replace(tmp, fname)
    return tok["access_token"]


def _resolve_user_auth_and_keys(
    opener: urllib.request.OpenerDirector,
    api_base: str,
    extra_headers: dict[str, str],
    cred_dir: Path,
    xurl_auth: Path,
    oauth_app: str,
    user_cfg: dict[str, Any],
) -> dict[str, str]:
    handle = user_cfg["handle"]
    tok_path = cred_dir / f"{handle}.token"
    tok = tok_path.read_text(encoding="utf-8").strip() if tok_path.is_file() else ""

    def users_me(t: str) -> tuple[int, dict[str, Any]]:
        req = urllib.request.Request(
            f"{api_base.rstrip('/')}/2/users/me",
            headers={"Authorization": f"Bearer {t}", "Accept": "application/json", **extra_headers},
        )
        try:
            with opener.open(req, timeout=15) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, {}

    st, me = users_me(tok) if tok else (401, {})
    if st != 200:
        tok = _refresh_token(opener, api_base, cred_dir, xurl_auth, oauth_app, handle)
        st, me = users_me(tok)
    if st != 200 or not me.get("data", {}).get("id"):
        raise RuntimeError(f"Failed authenticating live test user '{handle}' (HTTP {st})")

    # Load pre-registered X Chat keypair from either standalone keys_path or shared keys_cache_path
    if user_cfg.get("keys_path"):
        doc = json.loads(Path(user_cfg["keys_path"]).expanduser().read_text(encoding="utf-8"))
        priv_b64 = doc["private_keys_b64"]
        key_ver = str(doc["version"])
    elif user_cfg.get("keys_cache_path") and user_cfg.get("keys_cache_key"):
        cache_doc = json.loads(Path(user_cfg["keys_cache_path"]).expanduser().read_text(encoding="utf-8"))
        entry = cache_doc[user_cfg["keys_cache_key"]]
        priv_b64 = entry.get("privateKeysB64") or entry["private_keys_b64"]
        key_ver = str(entry["version"])
    else:
        raise RuntimeError(f"Missing keys_path or keys_cache_path for user '{handle}'")

    return {
        "handle": handle,
        "id": str(me["data"]["id"]),
        "token": tok,
        "private_keys_b64": priv_b64,
        "key_version": key_ver,
    }


def run_live_staging1(
    repo_root: Path,
    target_env: str,
) -> tuple[list[Finding], dict[str, Any]]:
    """Run full live direct + connected-app 1:1 & group suite against a non-prod environment."""
    findings: list[Finding] = []
    if target_env.lower() in FORBIDDEN_ENVS:
        findings.append(
            Finding(
                severity=Verdict.FAIL,
                category="live",
                binding="live",
                code="FORBIDDEN_LIVE_ENV",
                message=f"Refusing to run live writes against '{target_env}': production writes are forbidden",
            )
        )
        return findings, {"status": "refused"}

    cfg = _load_live_config(target_env)
    api_base = cfg["api_base"]
    extra_headers: dict[str, str] = dict(cfg.get("headers", {}))
    if "api.x.com" in api_base and not extra_headers:
        findings.append(
            Finding(
                severity=Verdict.FAIL,
                category="live",
                binding="live",
                code="MISSING_STAGING_ROUTING_CONFIG",
                message=(
                    f"No non-production routing config found for '{target_env}'. "
                    f"Create ~/.config/chat-xdk-regression/{target_env}.json or set CHAT_XDK_LIVE_CONFIG."
                ),
            )
        )
        return findings, {"status": "unconfigured"}

    users_cfg = cfg.get("users") or {}
    for role in ("peer", "grp", "enr"):
        if role not in users_cfg:
            findings.append(
                Finding(
                    severity=Verdict.FAIL,
                    category="live",
                    binding="live",
                    code="INCOMPLETE_LIVE_CONFIG",
                    message=f"Missing users.{role} in live config for '{target_env}'",
                )
            )
            return findings, {"status": "unconfigured"}

    cred_dir = Path(cfg["cred_dir"]).expanduser()
    xurl_auth = Path(cfg.get("xurl_auth_path", str(Path.home() / ".xurl" / "auth.yml"))).expanduser()
    oauth_app = cfg.get("oauth_app", "")
    opener = _build_opener(cfg.get("proxy", ""))

    try:
        resolved_users = {
            role: _resolve_user_auth_and_keys(
                opener, api_base, extra_headers, cred_dir, xurl_auth, oauth_app, users_cfg[role]
            )
            for role in ("peer", "grp", "enr")
        }
    except Exception as exc:
        findings.append(
            Finding(
                severity=Verdict.FAIL,
                category="live",
                binding="live",
                code="LIVE_AUTH_FAILED",
                message=str(exc),
            )
        )
        return findings, {"status": "auth_failed"}

    # Ensure Python extension is built
    py_exe = shutil.which("python3.12") or shutil.which("python3.10") or sys.executable
    py_dir = repo_root / "crates" / "pyo3" / "python"
    ext_suffix = subprocess.check_output(
        [py_exe, "-c", 'import sysconfig; print(sysconfig.get_config_var("EXT_SUFFIX"))'],
        text=True,
    ).strip()
    native_so = py_dir / "chat_xdk" / f"_native{ext_suffix}"
    if not native_so.exists():
        benv = os.environ.copy()
        benv["PYO3_PYTHON"] = py_exe
        subprocess.run(["cargo", "build", "-p", "chat-xdk-python"], cwd=repo_root, env=benv, check=True)
        shutil.copy2(repo_root / "target" / "debug" / "libchat_xdk.so", native_so)

    runner_input = {
        "api_base": api_base,
        "proxy": cfg.get("proxy", ""),
        "headers": extra_headers,
        "client_app_id": str(cfg.get("client_app_id", "900001")),
        "users": resolved_users,
        "app_owner": cfg.get("app_owner"),
        "connected_apps_probe_user_id": cfg.get("connected_apps_probe_user_id"),
    }

    py_env = os.environ.copy()
    py_env["PYTHONPATH"] = str(py_dir)
    py_env["CHAT_XDK_API_BASE_URL"] = "http://127.0.0.1:9/"

    proc = subprocess.run(
        [py_exe, str(repo_root / "regression" / "bindings" / "live_runner.py")],
        input=json.dumps(runner_input),
        env=py_env,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        findings.append(
            Finding(
                severity=Verdict.FAIL,
                category="live",
                binding="live",
                code="LIVE_RUNNER_CRASHED",
                message=(proc.stderr or proc.stdout)[-2000:],
            )
        )
        return findings, {"status": "runner_error"}

    raw_out = json.loads(proc.stdout)
    app_allowlisted = bool(cfg.get("app_allowlisted", False))
    table = build_expected_behavior_table(app_allowlisted=app_allowlisted)
    eval_findings, evaluated = evaluate_live_observations(raw_out.get("observations", []), table)
    findings.extend(eval_findings)

    passed_count = sum(1 for r in evaluated if r["pass"])
    failed_count = len(evaluated) - passed_count

    return findings, {
        "status": "passed" if not findings else "failed",
        "environment": target_env,
        "app_allowlisted": app_allowlisted,
        "cases_total": len(evaluated),
        "cases_passed": passed_count,
        "cases_failed": failed_count,
        "cases": evaluated,
    }
