"""Live X API regression layer (direct mode AND connected-app mode).

Drives real test accounts against the X API (defaulting to https://api.x.com,
overrideable via CHAT_XDK_API_BASE_URL) with optional extra HTTP headers via
`--header 'Name: value'` or `CHAT_XDK_REGRESSION_EXTRA_HEADERS`.

Credentials come from generic environment variables (for CI or direct invocation)
or an optional local JSON file (`CHAT_XDK_LIVE_CONFIG`, defaulting to
`~/.config/chat-xdk-regression/live.json`). Never prints or logs tokens or keys.

Every API call and recipient-side cryptographic verification is evaluated against
the declarative expected-behavior table (`build_expected_behavior_table`).
Deliberate protocol rejections (e.g. expected 400) pass when the expected status
is returned; real backend failures and recipient-side key/signature drops always
report as FAIL with their trace ID.
"""

from __future__ import annotations

import base64
import http.client
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .binding_exec import ALL_LIVE_BINDINGS, prepare_binding_drivers
from .models import Finding, Verdict

DEFAULT_API_BASE = "https://api.x.com"
_RETRYABLE_READ_STATUSES = frozenset({429, 500, 502, 503, 504})
_RETRYABLE_WRITE_STATUSES = frozenset({429, 502, 503, 504})
_RETRYABLE_TRANSPORT_ERRORS = (
    urllib.error.URLError,
    TimeoutError,
    http.client.HTTPException,
    OSError,
)


def _compute_retry_delay(
    attempt: int,
    status: int | None,
    headers: dict[str, str] | None = None,
    *,
    max_delay: float = 30.0,
    now_fn: Callable[[], float] = time.time,
    jitter_fn: Callable[[], float] = lambda: random.uniform(0.0, 0.5),
) -> float:
    hdrs = {k.lower(): v for k, v in (headers or {}).items()}
    if status == 429:
        retry_after = hdrs.get("retry-after", "").strip()
        if retry_after:
            try:
                return min(max_delay, max(1.0, float(retry_after))) + jitter_fn()
            except ValueError:
                pass
        reset_raw = hdrs.get("x-rate-limit-reset", "").strip()
        if reset_raw:
            try:
                wait = float(reset_raw) - now_fn()
                if wait > 0:
                    return min(max_delay, max(1.0, wait + 0.5)) + jitter_fn()
            except ValueError:
                pass
        return min(max_delay, 2.0 * (2**attempt)) + jitter_fn()
    return min(max_delay, 1.5 * (2**attempt)) + jitter_fn()


def _open_json_with_retry(
    opener: urllib.request.OpenerDirector,
    req_factory: Callable[[], urllib.request.Request],
    *,
    timeout: float = 20.0,
    max_attempts: int = 5,
    retry_statuses: frozenset[int] = _RETRYABLE_READ_STATUSES,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> tuple[int, dict[str, Any]]:
    last_exc: Exception | None = None
    for attempt in range(max_attempts):
        req = req_factory()
        try:
            with opener.open(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return resp.status, (json.loads(raw) if raw.strip() else {})
        except urllib.error.HTTPError as exc:
            hdrs = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
            raw = exc.read().decode("utf-8", errors="replace")
            if exc.code in retry_statuses and attempt + 1 < max_attempts:
                sleep_fn(_compute_retry_delay(attempt, exc.code, hdrs))
                continue
            try:
                parsed = json.loads(raw) if raw.strip() else {}
            except json.JSONDecodeError:
                parsed = {"raw": raw[:300]}
            return exc.code, parsed
        except _RETRYABLE_TRANSPORT_ERRORS as exc:
            last_exc = exc
            if attempt + 1 < max_attempts:
                sleep_fn(_compute_retry_delay(attempt, None))
                continue
            raise
    assert last_exc is not None
    raise last_exc


@dataclass(frozen=True)
class LiveCaseSpec:
    """Declarative expectation for a single live API + recipient-verification check."""

    case_id: str
    mode: str
    scope: str
    expected_statuses: tuple[int, ...]
    require_recipient_verify: bool = False
    deliberate_rejection: bool = False
    expected_error_substring: str = ""
    description: str = ""


def build_expected_behavior_table(app_allowlisted: bool) -> dict[str, LiveCaseSpec]:
    """Build the explicit expected-behavior table for all direct & connected-app live checks.

    When `app_allowlisted` is False (the test app is not allowlisted for
    connected-app 1:1 writes), connected-app 1:1 backend-verified writes are
    expected to return 400 (or 403 on read receipt) — while a 503 or unexpected
    status reports as FAIL. Direct-mode operations and non-key-change
    connected-app group operations are expected to succeed (with recipient-side
    cryptographic verification on direct sends and key changes), while
    connected-app group sends and group key-change routes are expected to be
    rejected with HTTP 400.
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
        LiveCaseSpec("direct.1on1.reject_unverified", "direct", "1on1", (200,), require_recipient_verify=True, description="reject_unverified=True rejects live event without signing keys"),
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
        LiveCaseSpec("connected_app.browser.reject_unverified", "connected_app", "1on1", (200,), require_recipient_verify=True, description="Browser WASM reject_unverified=True rejects live event without signing keys"),
        # Connected-app mode — groups:
        # Group sends, group key-change routes, and group archive/unarchive
        # deliberately reject third_party_app_signature with HTTP 400; other
        # non-key-change group actions are expected to succeed.
        LiveCaseSpec("connected_app.group.create", "connected_app", "group", (400,), deliberate_rejection=True),
        LiveCaseSpec("connected_app.group.send_message", "connected_app", "group", (400,), deliberate_rejection=True),
        LiveCaseSpec("connected_app.group.edit_title", "connected_app", "group", (200, 201)),
        LiveCaseSpec("connected_app.group.edit_description", "connected_app", "group", (200, 201)),
        LiveCaseSpec("connected_app.group.add_admins", "connected_app", "group", (200, 201)),
        LiveCaseSpec("connected_app.group.remove_admins", "connected_app", "group", (200, 201)),
        LiveCaseSpec("connected_app.group.invite_enable", "connected_app", "group", (200, 201)),
        LiveCaseSpec("connected_app.group.invite_disable", "connected_app", "group", (200, 201)),
        LiveCaseSpec("connected_app.group.mark_read", "connected_app", "group", (200, 201)),
        LiveCaseSpec("connected_app.group.mute", "connected_app", "group", (200, 201)),
        LiveCaseSpec("connected_app.group.unmute", "connected_app", "group", (200, 201)),
        LiveCaseSpec(
            "connected_app.group.archive",
            "connected_app",
            "group",
            (400,),
            deliberate_rejection=True,
            expected_error_substring="Invalid action signature",
        ),
        LiveCaseSpec(
            "connected_app.group.unarchive",
            "connected_app",
            "group",
            (400,),
            deliberate_rejection=True,
            expected_error_substring="Invalid action signature",
        ),
        LiveCaseSpec("connected_app.group.message_ttl_set", "connected_app", "group", (200, 201)),
        LiveCaseSpec("connected_app.group.message_ttl_remove", "connected_app", "group", (200, 201)),
        LiveCaseSpec("connected_app.group.delete_for_self", "connected_app", "group", (200, 201)),
        LiveCaseSpec("connected_app.group.remove_members", "connected_app", "group", (400,), deliberate_rejection=True),
        LiveCaseSpec("connected_app.group.add_members", "connected_app", "group", (400,), deliberate_rejection=True),
        LiveCaseSpec("connected_app.group.key_rotation", "connected_app", "group", (400,), deliberate_rejection=True),
        LiveCaseSpec("connected_app.group.leave", "connected_app", "group", (400,), deliberate_rejection=True),
        LiveCaseSpec("connected_app.group.delete_for_all_rejected", "connected_app", "group", (400,), deliberate_rejection=True),
        LiveCaseSpec("connected_app.group.delete_for_all_empty_sigs_rejected", "connected_app", "group", (400,), deliberate_rejection=True),
        LiveCaseSpec("connected_app.group.delete_conversation", "connected_app", "group", (200, 201)),
    ]
    return {s.case_id: s for s in specs}


def evaluate_live_observations(
    observations: list[dict[str, Any]],
    table: dict[str, LiveCaseSpec],
) -> tuple[list[Finding], list[dict[str, Any]]]:
    """Evaluate observed live results against the declarative expected-behavior table."""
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
            error_ok = (not spec.expected_error_substring) or (
                spec.expected_error_substring in note
            )
            passed = status_ok and error_ok
            if not status_ok:
                fail_reason = (
                    f"expected HTTP {list(spec.expected_statuses)}, got HTTP {status} "
                    f"(trace={trace_id}): {note}"
                )
            else:
                fail_reason = (
                    f"expected error containing {spec.expected_error_substring!r}, "
                    f"got HTTP {status} (trace={trace_id}): {note}"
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

        binding_tag = str(row.get("binding") or "")
        evaluated.append(
            {
                "binding": binding_tag or "live",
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
            b_label = f"live:{binding_tag}:{spec.mode}" if binding_tag else f"live:{spec.mode}"
            findings.append(
                Finding(
                    severity=Verdict.FAIL,
                    category="live",
                    binding=b_label,
                    code=code,
                    symbol=cid,
                    message=fail_reason,
                    details={"binding": binding_tag, "status": status, "expected": list(spec.expected_statuses), "trace_id": trace_id},
                )
            )

    return findings, evaluated


def parse_extra_headers(cli_headers: list[str] | None = None, env_raw: str | None = None) -> dict[str, str]:
    """Parse extra HTTP headers from CHAT_XDK_REGRESSION_EXTRA_HEADERS and --header flags."""
    headers: dict[str, str] = {}
    raw = env_raw if env_raw is not None else os.environ.get("CHAT_XDK_REGRESSION_EXTRA_HEADERS", "")
    raw = raw.strip()
    if raw:
        if raw.startswith("{"):
            parsed = json.loads(raw)
            if not isinstance(parsed, dict):
                raise ValueError("CHAT_XDK_REGRESSION_EXTRA_HEADERS JSON must be an object")
            for k, v in parsed.items():
                headers[str(k).strip()] = str(v).strip()
        else:
            for item in re.split(r"[\n;]+", raw):
                item = item.strip()
                if not item:
                    continue
                if ":" not in item:
                    raise ValueError(f"Invalid header entry '{item}': expected 'Name: value'")
                k, v = item.split(":", 1)
                headers[k.strip()] = v.strip()

    for entry in cli_headers or []:
        if ":" not in entry:
            raise ValueError(f"Invalid --header '{entry}': expected 'Name: value'")
        k, v = entry.split(":", 1)
        headers[k.strip()] = v.strip()

    return headers


def _load_live_config() -> dict[str, Any]:
    cfg_path_env = os.environ.get("CHAT_XDK_LIVE_CONFIG", "").strip()
    cfg_path = (
        Path(cfg_path_env).expanduser()
        if cfg_path_env
        else Path.home() / ".config" / "chat-xdk-regression" / "live.json"
    )
    cfg: dict[str, Any] = {}
    if cfg_path.is_file():
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))

    if os.environ.get("CHAT_XDK_API_BASE_URL"):
        cfg["api_base"] = os.environ["CHAT_XDK_API_BASE_URL"].strip()
    cfg.setdefault("api_base", DEFAULT_API_BASE)
    if os.environ.get("CHAT_XDK_LIVE_PROXY"):
        cfg["proxy"] = os.environ["CHAT_XDK_LIVE_PROXY"].strip()
    if os.environ.get("CHAT_XDK_LIVE_CLIENT_APP_ID"):
        cfg["client_app_id"] = os.environ["CHAT_XDK_LIVE_CLIENT_APP_ID"].strip()
    if os.environ.get("CHAT_XDK_LIVE_APP_ALLOWLISTED"):
        cfg["app_allowlisted"] = os.environ["CHAT_XDK_LIVE_APP_ALLOWLISTED"].strip().lower() in ("1", "true", "yes")
    if os.environ.get("CHAT_XDK_LIVE_APP_OWNER_JSON"):
        cfg["app_owner"] = json.loads(os.environ["CHAT_XDK_LIVE_APP_OWNER_JSON"])
    if os.environ.get("CHAT_XDK_LIVE_CONNECTED_APPS_PROBE_USER_ID"):
        cfg["connected_apps_probe_user_id"] = os.environ["CHAT_XDK_LIVE_CONNECTED_APPS_PROBE_USER_ID"].strip()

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


def _exchange_refresh_token(
    opener: urllib.request.OpenerDirector,
    api_base: str,
    refresh_token: str,
    client_id: str,
    client_secret: str = "",
) -> tuple[str, str]:
    """Exchange an OAuth 2.0 refresh token for a fresh (access_token, rotated_refresh_token)."""
    form = urllib.parse.urlencode(
        {"grant_type": "refresh_token", "refresh_token": refresh_token, "client_id": client_id}
    ).encode("utf-8")
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    if client_secret:
        headers["Authorization"] = "Basic " + base64.b64encode(
            f"{client_id}:{client_secret}".encode("utf-8")
        ).decode("ascii")
    status, tok = _open_json_with_retry(
        opener,
        lambda: urllib.request.Request(
            f"{api_base.rstrip('/')}/2/oauth2/token", data=form, method="POST", headers=headers
        ),
        timeout=20,
        retry_statuses=_RETRYABLE_WRITE_STATUSES,
    )
    if status < 200 or status >= 300:
        raise RuntimeError(f"OAuth 2.0 token refresh failed with HTTP {status}")
    access = str(tok.get("access_token") or "")
    rotated = str(tok.get("refresh_token") or "")
    if not access:
        raise RuntimeError("OAuth 2.0 refresh response did not contain access_token")
    return access, rotated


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
    access, rotated = _exchange_refresh_token(opener, api_base, refresh_tok, cid, secret)
    for fname, val in ((token_file, access), (refresh_file, rotated)):
        if val:
            tmp = fname.with_suffix(fname.suffix + ".tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(val + "\n")
            os.replace(tmp, fname)
    return access


def _resolve_user(
    role: str,
    opener: urllib.request.OpenerDirector,
    api_base: str,
    extra_headers: dict[str, str],
    cfg: dict[str, Any],
    rotated_out: dict[str, str],
) -> dict[str, str]:
    """Resolve token, user id, and pre-registered X Chat keys for a role (peer|grp|enr)."""
    prefix = f"CHAT_XDK_LIVE_{role.upper()}"
    env_tok = os.environ.get(f"{prefix}_TOKEN", "").strip()
    env_refresh = os.environ.get(f"{prefix}_REFRESH_TOKEN", "").strip()
    env_keys = os.environ.get(f"{prefix}_KEYS_B64", "").strip()
    env_ver = os.environ.get(f"{prefix}_KEY_VERSION", "").strip()
    oauth_cid = os.environ.get("CHAT_XDK_LIVE_OAUTH2_CLIENT_ID", "").strip()
    oauth_csec = os.environ.get("CHAT_XDK_LIVE_OAUTH2_CLIENT_SECRET", "").strip()

    users_cfg = cfg.get("users") or {}
    ucfg = users_cfg.get(role) or {}
    cred_dir = Path(cfg["cred_dir"]).expanduser() if cfg.get("cred_dir") else Path()
    xurl_auth = Path(cfg.get("xurl_auth_path", str(Path.home() / ".xurl" / "auth.yml"))).expanduser()
    oauth_app = cfg.get("oauth_app", "")

    def users_me(t: str) -> tuple[int, dict[str, Any]]:
        return _open_json_with_retry(
            opener,
            lambda: urllib.request.Request(
                f"{api_base.rstrip('/')}/2/users/me",
                headers={"Authorization": f"Bearer {t}", "Accept": "application/json", **extra_headers},
            ),
            timeout=15,
            retry_statuses=_RETRYABLE_READ_STATUSES,
        )

    tok = env_tok
    handle = ucfg.get("handle", role)
    if not tok and env_refresh:
        if not oauth_cid:
            raise RuntimeError(
                f"{prefix}_REFRESH_TOKEN is set without CHAT_XDK_LIVE_OAUTH2_CLIENT_ID"
            )
        tok, new_refresh = _exchange_refresh_token(opener, api_base, env_refresh, oauth_cid, oauth_csec)
        if new_refresh:
            rotated_out[f"{prefix}_REFRESH_TOKEN"] = new_refresh
    elif not tok and ucfg.get("handle") and cred_dir != Path():
        tok_path = cred_dir / f"{handle}.token"
        tok = tok_path.read_text(encoding="utf-8").strip() if tok_path.is_file() else ""

    if not tok:
        raise RuntimeError(
            f"Missing credentials for live user '{role}' "
            f"(set {prefix}_TOKEN or {prefix}_REFRESH_TOKEN + CHAT_XDK_LIVE_OAUTH2_CLIENT_ID, or CHAT_XDK_LIVE_CONFIG)"
        )

    st, me = users_me(tok)
    if st != 200 and env_refresh and oauth_cid and f"{prefix}_REFRESH_TOKEN" not in rotated_out:
        tok, new_refresh = _exchange_refresh_token(opener, api_base, env_refresh, oauth_cid, oauth_csec)
        if new_refresh:
            rotated_out[f"{prefix}_REFRESH_TOKEN"] = new_refresh
        st, me = users_me(tok)
    elif st != 200 and not env_tok and not env_refresh and ucfg.get("handle") and cred_dir != Path():
        tok = _refresh_token(opener, api_base, cred_dir, xurl_auth, oauth_app, handle)
        st, me = users_me(tok)
    if st != 200 or not me.get("data", {}).get("id"):
        raise RuntimeError(
            f"Failed authenticating live user '{role}' via GET /2/users/me (HTTP {st}, has_id={bool(me.get('data', {}).get('id'))})"
        )

    if env_keys and env_ver:
        priv_b64, key_ver = env_keys, env_ver
    elif ucfg.get("keys_path"):
        doc = json.loads(Path(ucfg["keys_path"]).expanduser().read_text(encoding="utf-8"))
        priv_b64, key_ver = doc["private_keys_b64"], str(doc["version"])
    elif ucfg.get("keys_cache_path") and ucfg.get("keys_cache_key"):
        cache_doc = json.loads(Path(ucfg["keys_cache_path"]).expanduser().read_text(encoding="utf-8"))
        entry = cache_doc[ucfg["keys_cache_key"]]
        priv_b64 = entry.get("privateKeysB64") or entry["private_keys_b64"]
        key_ver = str(entry["version"])
    else:
        raise RuntimeError(
            f"Missing key material for live user '{role}' "
            f"(set {prefix}_KEYS_B64 and {prefix}_KEY_VERSION, or configure CHAT_XDK_LIVE_CONFIG)"
        )

    return {
        "handle": handle,
        "id": str(me["data"]["id"]),
        "token": tok,
        "private_keys_b64": priv_b64,
        "key_version": key_ver,
    }


# 9 pairwise edge-disjoint (peer, enr, grp) triples over a 5-account pool (K_5 has 10 edges)
# so every binding owns an isolated 1:1 conversation {peer, enr} when live CI jobs run in parallel.
_K5_BINDING_SLOTS: dict[str, tuple[int, int, int]] = {
    "rust": (0, 1, 2),
    "python": (0, 2, 3),
    "js_node": (0, 3, 4),
    "js_browser": (0, 4, 1),
    "go": (1, 2, 3),
    "php": (1, 3, 4),
    "jvm": (1, 4, 0),
    "dotnet": (2, 3, 4),
    "ruby": (2, 4, 0),
}


def _resolve_pool_account(
    entry: dict[str, Any],
    opener: urllib.request.OpenerDirector,
    api_base: str,
    extra_headers: dict[str, str],
) -> dict[str, str]:
    tok = str(entry["token"]).strip()
    priv_b64 = str(entry["private_keys_b64"]).strip()
    key_ver = str(entry["key_version"]).strip()
    status, me = _open_json_with_retry(
        opener,
        lambda: urllib.request.Request(
            f"{api_base}/2/users/me",
            headers={"Authorization": f"Bearer {tok}", "Accept": "application/json", **extra_headers},
        ),
        timeout=20,
        retry_statuses=_RETRYABLE_READ_STATUSES,
    )
    if status != 200 or not me.get("data", {}).get("id"):
        raise RuntimeError(f"Failed resolving pool account via GET /2/users/me (HTTP {status})")
    return {
        "id": str(me["data"]["id"]),
        "token": tok,
        "private_keys_b64": priv_b64,
        "key_version": key_ver,
    }


def run_live_suite(
    repo_root: Path,
    cli_headers: list[str] | None = None,
    base_url_override: str | None = None,
    requested_bindings: list[str] | None = None,
) -> tuple[list[Finding], dict[str, Any]]:
    """Run full live direct + connected-app 1:1 & group suite across every requested binding."""
    findings: list[Finding] = []
    cfg = _load_live_config()
    api_base = (base_url_override or cfg["api_base"]).rstrip("/")

    # Merge config headers (if any) with env & CLI --header overrides (CLI wins).
    extra_headers: dict[str, str] = dict(cfg.get("headers") or {})
    try:
        extra_headers.update(parse_extra_headers(cli_headers))
    except ValueError as exc:
        findings.append(
            Finding(
                severity=Verdict.FAIL,
                category="live",
                binding="live",
                code="INVALID_EXTRA_HEADER",
                message=str(exc),
            )
        )
        return findings, {"status": "config_error"}

    opener = _build_opener(cfg.get("proxy", ""))
    rotated_out: dict[str, str] = {}

    explicit = bool(requested_bindings)
    wanted = list(requested_bindings) if requested_bindings else list(ALL_LIVE_BINDINGS)

    raw_pool = os.environ.get("CHAT_XDK_LIVE_BOT_POOL_JSON", "").strip()
    pool_entries: list[dict[str, Any]] = json.loads(raw_pool) if raw_pool else list(cfg.get("bot_pool") or [])
    use_pool = len(pool_entries) >= 5 and all(b in _K5_BINDING_SLOTS for b in wanted)

    resolved_pool: dict[int, dict[str, str]] = {}
    resolved_users: dict[str, dict[str, str]] = {}
    try:
        if use_pool:
            needed_indices = sorted({idx for b in wanted for idx in _K5_BINDING_SLOTS[b]})
            for idx in needed_indices:
                resolved_pool[idx] = _resolve_pool_account(pool_entries[idx], opener, api_base, extra_headers)
        else:
            resolved_users = {
                role: _resolve_user(role, opener, api_base, extra_headers, cfg, rotated_out)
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
    finally:
        # Persist any rotated OAuth 2.0 refresh tokens immediately (chmod 600, never printed)
        # so CI can sync them back to repository secrets even if a later test case fails.
        rot_path = os.environ.get("CHAT_XDK_LIVE_ROTATED_REFRESH_OUT", "").strip()
        if rot_path and rotated_out:
            p = Path(rot_path)
            p.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(rotated_out, fh)

    py_exe = shutil.which("python3.12") or shutil.which("python3.10") or sys.executable
    app_allowlisted = bool(cfg.get("app_allowlisted", False))
    table = build_expected_behavior_table(app_allowlisted=app_allowlisted)

    all_evaluated: list[dict[str, Any]] = []
    per_binding: dict[str, dict[str, Any]] = {}

    with tempfile.TemporaryDirectory(prefix="chat-xdk-live-workers-") as tmp:
        tmp_path = Path(tmp)
        drivers, skipped, build_errors = prepare_binding_drivers(repo_root, wanted, tmp_path, for_live=True)

        for b, err in build_errors.items():
            findings.append(
                Finding(
                    severity=Verdict.FAIL,
                    category="live",
                    binding=f"live:{b}",
                    code="LIVE_WORKER_BUILD_FAILED",
                    message=err,
                )
            )
            per_binding[b] = {"status": "build_failed", "passed": 0, "failed": 1, "total": 0}

        if explicit:
            for b, reason in skipped.items():
                findings.append(
                    Finding(
                        severity=Verdict.FAIL,
                        category="live",
                        binding=f"live:{b}",
                        code="LIVE_BINDING_UNAVAILABLE",
                        message=f"Explicitly requested live binding '{b}' is unavailable: {reason}",
                    )
                )
                per_binding[b] = {"status": "unavailable", "passed": 0, "failed": 1, "total": 0}

        # Share pre-flight features + public_keys across all bindings in one run to avoid rate-limit waste.
        shared_features: dict[str, Any] | None = None
        shared_pks: dict[str, Any] | None = None
        helper_drv = drivers.get("rust") or drivers.get("python") or drivers.get("go")
        if "js_browser" in wanted and helper_drv is None:
            helper_drivers, _, _ = prepare_binding_drivers(repo_root, ["rust"], tmp_path, for_live=True)
            helper_drv = helper_drivers.get("rust")

        for b in wanted:
            drv = drivers.get(b)
            if drv is None:
                continue
            is_browser = b == "js_browser"
            if b == "rust":
                worker_cmd = list(drv.cmd_prefix)
            elif is_browser:
                worker_cmd = [*drv.cmd_prefix, "live-worker", "--browser"]
            else:
                worker_cmd = [*drv.cmd_prefix, "live-worker"]

            if use_pool:
                p_idx, e_idx, g_idx = _K5_BINDING_SLOTS[b]
                binding_users = {
                    "peer": resolved_pool[p_idx],
                    "enr": resolved_pool[e_idx],
                    "grp": resolved_pool[g_idx],
                }
            else:
                binding_users = resolved_users

            runner_input: dict[str, Any] = {
                "binding": b,
                "browser_mode": is_browser,
                "worker_cmd": worker_cmd,
                "worker_cwd": str(drv.cwd),
                "worker_env": drv.env,
                "api_base": api_base,
                "proxy": cfg.get("proxy", ""),
                "headers": extra_headers,
                "client_app_id": str(cfg.get("client_app_id", "900001")),
                "users": binding_users,
                "app_owner": cfg.get("app_owner"),
                "connected_apps_probe_user_id": cfg.get("connected_apps_probe_user_id"),
                "shared_features": shared_features,
                "shared_public_keys": None if use_pool else shared_pks,
            }
            if is_browser and helper_drv is not None:
                runner_input["helper_worker_cmd"] = (
                    list(helper_drv.cmd_prefix)
                    if helper_drv.name == "rust"
                    else [*helper_drv.cmd_prefix, "live-worker"]
                )
                runner_input["helper_worker_cwd"] = str(helper_drv.cwd)
                runner_input["helper_worker_env"] = helper_drv.env

            proc = subprocess.run(
                [py_exe, str(repo_root / "regression" / "bindings" / "live_runner.py")],
                input=json.dumps(runner_input),
                env=os.environ.copy(),
                capture_output=True,
                text=True,
            )
            if proc.returncode != 0:
                findings.append(
                    Finding(
                        severity=Verdict.FAIL,
                        category="live",
                        binding=f"live:{b}",
                        code="LIVE_RUNNER_CRASHED",
                        message=(proc.stderr or proc.stdout)[-2000:],
                    )
                )
                per_binding[b] = {"status": "runner_error", "passed": 0, "failed": 1, "total": 0}
                continue

            raw_out = json.loads(proc.stdout)
            if shared_features is None and raw_out.get("shared_features"):
                shared_features = raw_out["shared_features"]
            if shared_pks is None and raw_out.get("shared_public_keys"):
                shared_pks = raw_out["shared_public_keys"]

            eval_findings, evaluated = evaluate_live_observations(raw_out.get("observations", []), table)
            findings.extend(eval_findings)
            all_evaluated.extend(evaluated)
            b_passed = sum(1 for r in evaluated if r["pass"])
            b_failed = len(evaluated) - b_passed
            per_binding[b] = {
                "status": "passed" if b_failed == 0 else "failed",
                "passed": b_passed,
                "failed": b_failed,
                "total": len(evaluated),
            }

    passed_count = sum(1 for r in all_evaluated if r["pass"])
    failed_count = len(all_evaluated) - passed_count

    return findings, {
        "status": "passed" if not findings else "failed",
        "api_base": api_base,
        "app_allowlisted": app_allowlisted,
        "bindings": per_binding,
        "skipped": skipped,
        "cases_total": len(all_evaluated),
        "cases_passed": passed_count,
        "cases_failed": failed_count,
        "cases": all_evaluated,
    }
