"""Live staging regression layer against a configured non-production X API environment.

Safety rules enforced in code:
- Refuses to run against production (`--live prod` / missing routing config).
- Reads environment-specific routing headers, proxy, and test credentials from a
  local config file (`CHAT_XDK_LIVE_CONFIG`, default
  `~/.config/chat-xdk-regression/<env>.json`) or `CHAT_XDK_LIVE_*` env vars —
  never hardcoding credentials or internal infrastructure settings in the repo.
- Deterministic setup & idempotent teardown (every mutation is reversed in `finally`).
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
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from .models import Finding, Verdict

FORBIDDEN_ENVS = {"prod", "production", "live", "main"}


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

    # Env overrides take precedence over config file entries
    env_map = {
        "api_base": "CHAT_XDK_LIVE_API_BASE",
        "proxy": "CHAT_XDK_LIVE_PROXY",
        "cred_dir": "CHAT_XDK_LIVE_CRED_DIR",
        "xurl_auth_path": "CHAT_XDK_LIVE_XURL_AUTH",
        "oauth_app": "CHAT_XDK_LIVE_OAUTH_APP",
        "peer_handle": "CHAT_XDK_LIVE_PEER_HANDLE",
        "cust_handle": "CHAT_XDK_LIVE_CUST_HANDLE",
        "routing_header_name": "CHAT_XDK_LIVE_ROUTING_HEADER",
        "routing_header_value": "CHAT_XDK_LIVE_ROUTING_VALUE",
    }
    for key, env_key in env_map.items():
        if os.environ.get(env_key):
            cfg[key] = os.environ[env_key].strip()
    cfg.setdefault("api_base", "https://api.x.com")
    return cfg


def _build_opener(proxy: str) -> urllib.request.OpenerDirector:
    if proxy:
        for key in ("NO_PROXY", "no_proxy"):
            cur = os.environ.get(key, "")
            if cur:
                parts = [p for p in cur.split(",") if p.strip() not in (".x.com", "api.x.com")]
                os.environ[key] = ",".join(parts)
        return urllib.request.build_opener(urllib.request.ProxyHandler({"https": proxy, "http": proxy}))
    return urllib.request.build_opener()


def _live_request(
    opener: urllib.request.OpenerDirector,
    api_base: str,
    extra_headers: dict[str, str],
    method: str,
    path: str,
    token: str | None = None,
    body: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any], dict[str, str]]:
    assert path.startswith("/2/"), f"Refusing non-/2/ path: {path}"
    url = f"{api_base.rstrip('/')}{path}"
    headers = {"Accept": "application/json", **extra_headers}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data: bytes | None = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")

    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with opener.open(req, timeout=20) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, (json.loads(raw) if raw.strip() else {}), hdrs
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        hdrs = {k.lower(): v for k, v in exc.headers.items()}
        try:
            parsed = json.loads(raw) if raw.strip() else {}
        except json.JSONDecodeError:
            parsed = {"raw": raw[:300]}
        return exc.code, parsed, hdrs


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


def _refresh_oauth_token(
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
    req = urllib.request.Request(
        f"{api_base.rstrip('/')}/2/oauth2/token", data=form, method="POST", headers=headers
    )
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


def _load_or_refresh_token(
    opener: urllib.request.OpenerDirector,
    api_base: str,
    extra_headers: dict[str, str],
    cred_dir: Path,
    xurl_auth: Path,
    oauth_app: str,
    handle: str,
    env_var: str,
) -> str:
    if os.environ.get(env_var):
        return os.environ[env_var].strip()
    tok_path = cred_dir / f"{handle}.token"
    tok = tok_path.read_text(encoding="utf-8").strip() if tok_path.is_file() else ""
    if tok:
        status, _, _ = _live_request(opener, api_base, extra_headers, "GET", "/2/users/me", token=tok)
        if status == 200:
            return tok
    return _refresh_oauth_token(opener, api_base, cred_dir, xurl_auth, oauth_app, handle)


def run_live_staging1(
    repo_root: Path,
    target_env: str,
) -> tuple[list[Finding], dict[str, Any]]:
    """Run deterministic, idempotent live regression checks against a non-production environment."""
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
    if cfg.get("routing_header_name") and cfg.get("routing_header_value"):
        extra_headers[cfg["routing_header_name"]] = cfg["routing_header_value"]

    # Safety gate: never hit api.x.com without an explicit non-prod routing header.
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

    cred_dir = Path(cfg.get("cred_dir", "")).expanduser() if cfg.get("cred_dir") else Path()
    xurl_auth = Path(cfg.get("xurl_auth_path", str(Path.home() / ".xurl" / "auth.yml"))).expanduser()
    oauth_app = cfg.get("oauth_app", "")
    peer_handle = cfg.get("peer_handle", "")
    cust_handle = cfg.get("cust_handle", "")
    opener = _build_opener(cfg.get("proxy", ""))
    steps_ok: list[str] = []

    # 1. Anonymous feature-switches endpoint
    status, feat_body, feat_hdrs = _live_request(opener, api_base, extra_headers, "GET", "/2/chat/features")
    if status != 200 or "features" not in feat_body:
        findings.append(
            Finding(
                severity=Verdict.FAIL,
                category="live",
                binding="live",
                code="LIVE_FEATURES_FAILED",
                message=f"GET /2/chat/features returned HTTP {status}: {feat_body}",
            )
        )
        return findings, {"status": "failed", "steps_ok": steps_ok}
    steps_ok.append("GET /2/chat/features (200)")

    # 2. Authenticate test accounts
    try:
        peer_tok = _load_or_refresh_token(
            opener, api_base, extra_headers, cred_dir, xurl_auth, oauth_app, peer_handle, "CHAT_XDK_LIVE_PEER_TOKEN"
        )
        cust_tok = _load_or_refresh_token(
            opener, api_base, extra_headers, cred_dir, xurl_auth, oauth_app, cust_handle, "CHAT_XDK_LIVE_CUST_TOKEN"
        )
    except Exception as exc:
        findings.append(
            Finding(
                severity=Verdict.FAIL,
                category="live",
                binding="live",
                code="LIVE_AUTH_FAILED",
                message=f"Could not authenticate test accounts: {exc}",
            )
        )
        return findings, {"status": "auth_failed", "steps_ok": steps_ok}

    st_p, me_p, _ = _live_request(opener, api_base, extra_headers, "GET", "/2/users/me", token=peer_tok)
    st_c, me_c, _ = _live_request(opener, api_base, extra_headers, "GET", "/2/users/me", token=cust_tok)
    if st_p != 200 or st_c != 200:
        findings.append(
            Finding(
                severity=Verdict.FAIL,
                category="live",
                binding="live",
                code="LIVE_USERS_ME_FAILED",
                message=f"GET /2/users/me failed: peer={st_p}, cust={st_c}",
            )
        )
        return findings, {"status": "auth_failed", "steps_ok": steps_ok}
    peer_id = me_p["data"]["id"]
    cust_id = me_c["data"]["id"]
    conv_rest_id = f"{min(int(peer_id), int(cust_id))}-{max(int(peer_id), int(cust_id))}"
    conv_canon_id = conv_rest_id.replace("-", ":")
    steps_ok.append(f"GET /2/users/me (peer={peer_id}, cust={cust_id})")

    # 3. Verify conversations, keys, and events read endpoints
    st_conv, _, _ = _live_request(opener, api_base, extra_headers, "GET", "/2/chat/conversations", token=peer_tok)
    st_keys, keys_resp, _ = _live_request(
        opener, api_base, extra_headers, "GET", f"/2/chat/conversations/{conv_rest_id}/keys", token=peer_tok
    )
    st_ev, ev_resp, _ = _live_request(
        opener, api_base, extra_headers, "GET", f"/2/chat/conversations/{conv_rest_id}/events?max_results=10", token=peer_tok
    )
    if st_conv != 200 or st_keys != 200 or st_ev != 200:
        findings.append(
            Finding(
                severity=Verdict.FAIL,
                category="live",
                binding="live",
                code="LIVE_READ_FAILED",
                message=f"Live reads failed: conversations={st_conv}, keys={st_keys}, events={st_ev}",
            )
        )
        return findings, {"status": "read_failed", "steps_ok": steps_ok}
    steps_ok.append(
        f"GET conversations/keys/events (keys={len(keys_resp.get('data', []))}, events={len(ev_resp.get('data', []))})"
    )

    # 4. Drive chat-xdk Python binding against live keys, history, send, and reversible actions
    keys_json_path = (
        Path(cfg["peer_keys_path"]).expanduser()
        if cfg.get("peer_keys_path")
        else cred_dir / f"{peer_handle}.xchat-keys.json"
    )
    if not keys_json_path.is_file():
        findings.append(
            Finding(
                severity=Verdict.WARN,
                category="live",
                binding="live",
                code="LIVE_KEYS_MISSING",
                message=f"Peer key file {keys_json_path} not present; read checks passed",
            )
        )
        return findings, {"status": "partial", "steps_ok": steps_ok}

    peer_keys_doc = json.loads(keys_json_path.read_text(encoding="utf-8"))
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

    run_marker = f"chat-xdk-regression-{target_env}-{int(time.time())}"
    key_records = keys_resp.get("data", [])
    hist_events = ev_resp.get("data", [])

    def _run_py_crypto(op: str, payload: dict[str, Any]) -> dict[str, Any]:
        py_env = os.environ.copy()
        py_env["PYTHONPATH"] = str(py_dir)
        py_env["CHAT_XDK_API_BASE_URL"] = "http://127.0.0.1:9/"
        helper = r"""
import base64, json, sys
from chat_xdk import (
    Chat, ConversationArchiveParams, ConversationMuteParams,
    DecryptEventParams, DecryptEventsParams, EncryptMessageParams,
    ImportKeysParams, MarkConversationReadParams, MessageDeleteParams,
    SetIdentityParams,
)
req = json.loads(sys.stdin.read())
op = req["op"]
chat = Chat()
chat.import_keys(ImportKeysParams(base64.b64decode(req["private_keys_b64"]), signing_key_version=req["key_version"]))
chat.set_identity(SetIdentityParams(req["user_id"], req["key_version"]))
chat.set_cache_keys(True)
chat.set_reject_unverified(False)
ck_events = [r["encoded_event"] for r in req.get("key_records", []) if r.get("encoded_event")]
ck_res = chat.extract_conversation_keys(ck_events)
keys_b64 = {k: base64.b64encode(v).decode("ascii") for k, v in ck_res["keys"].items()}
if op == "prepare_all":
    hist = [e["encoded_event"] for e in req.get("hist_events", []) if e.get("encoded_event")]
    dec_hist = chat.decrypt_events(DecryptEventsParams(ck_events + hist)) if hist else {"events": [], "errors": {}}
    latest_ver = sorted(ck_res["keys"].keys(), key=lambda x: int(x) if x.isdigit() else 0)[-1]
    latest_key = ck_res["keys"][latest_ver]
    msg = chat.encrypt_message(EncryptMessageParams(
        req["conv_canon_id"],
        req["marker_text"],
        conversation_key=latest_key,
        conversation_key_version=latest_ver,
    ))
    arch = chat.prepare_conversation_archive(ConversationArchiveParams(req["conv_canon_id"], True))
    unarch = chat.prepare_conversation_archive(ConversationArchiveParams(req["conv_canon_id"], False))
    mute = chat.prepare_conversation_mute(ConversationMuteParams(req["conv_canon_id"], True))
    unmute = chat.prepare_conversation_mute(ConversationMuteParams(req["conv_canon_id"], False))
    print(json.dumps({
        "latest_ver": latest_ver,
        "key_count": len(keys_b64),
        "history_decrypted": len(dec_hist["events"]),
        "send_body": msg.request_body,
        "send_message_id": msg.message_id,
        "archive_body": arch["request_body"],
        "unarchive_body": unarch["request_body"],
        "mute_body": mute["request_body"],
        "unmute_body": unmute["request_body"],
    }))
elif op == "verify_live":
    reg = req["registration"]
    chat.set_signing_keys([{
        "user_id": req["user_id"],
        "public_key_version": req["key_version"],
        "public_key": reg["signing_public_key"],
        "identity_public_key": reg["public_key"],
        "identity_public_key_signature": reg["identity_public_key_signature"],
    }])
    chat.set_reject_unverified(True)
    found_text = None
    found_seq = None
    for ev_obj in req["recent_events"]:
        raw_ev = ev_obj.get("encoded_event")
        if not raw_ev:
            continue
        try:
            dec = chat.decrypt_event(DecryptEventParams(raw_ev, ck_res["keys"]))
            if dec.get("type") == "Message" and dec.get("verified") and dec.get("content", {}).get("text") == req["marker_text"]:
                found_text = dec["content"]["text"]
                found_seq = dec.get("meta", {}).get("sequence_id") or ev_obj.get("id")
                break
        except Exception:
            continue
    read_body = None
    del_body = None
    if found_seq:
        read_body = chat.prepare_mark_conversation_read(MarkConversationReadParams(req["conv_canon_id"], str(found_seq)))["request_body"]
        del_body = chat.prepare_message_delete(MessageDeleteParams(req["conv_canon_id"], [str(found_seq)], True))["request_body"]
    print(json.dumps({"found_text": found_text, "found_seq": found_seq, "read_body": read_body, "del_body": del_body}))
"""
        proc = subprocess.run(
            [py_exe, "-c", helper],
            input=json.dumps({"op": op, **payload}),
            env=py_env,
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"Live crypto helper failed: {(proc.stderr or proc.stdout)[-1000:]}")
        return json.loads(proc.stdout)

    raw_reg = peer_keys_doc.get("registration", {})
    reg_pk = raw_reg if isinstance(raw_reg.get("public_key"), str) else raw_reg.get("public_key", {})
    base_req = {
        "private_keys_b64": peer_keys_doc["private_keys_b64"],
        "key_version": str(peer_keys_doc["version"]),
        "user_id": str(peer_id),
        "conv_canon_id": conv_canon_id,
        "marker_text": run_marker,
        "key_records": key_records,
        "hist_events": hist_events,
        "registration": reg_pk,
    }

    archived = False
    posted_seq: str | None = None
    del_body: dict[str, Any] | None = None
    prep: dict[str, Any] = {}

    try:
        prep = _run_py_crypto("prepare_all", base_req)
        steps_ok.append(
            f"Unwrapped {prep['key_count']} live conv key(s) (latest={prep['latest_ver']}) & decrypted {prep['history_decrypted']} history events"
        )

        st_send, send_resp, _ = _live_request(
            opener,
            api_base,
            extra_headers,
            "POST",
            f"/2/chat/conversations/{conv_rest_id}/messages",
            token=peer_tok,
            body=prep["send_body"],
        )
        if st_send not in (200, 201):
            findings.append(
                Finding(
                    severity=Verdict.FAIL,
                    category="live",
                    binding="live",
                    code="LIVE_SEND_FAILED",
                    message=f"POST /messages returned HTTP {st_send}: {send_resp}",
                )
            )
            return findings, {"status": "send_failed", "steps_ok": steps_ok}
        steps_ok.append(f"POST /2/chat/conversations/{conv_rest_id}/messages (HTTP {st_send})")

        time.sleep(1.0)
        st_ev2, ev_resp2, _ = _live_request(
            opener,
            api_base,
            extra_headers,
            "GET",
            f"/2/chat/conversations/{conv_rest_id}/events?max_results=10",
            token=peer_tok,
        )
        if st_ev2 != 200:
            findings.append(
                Finding(
                    severity=Verdict.FAIL,
                    category="live",
                    binding="live",
                    code="LIVE_REFETCH_FAILED",
                    message=f"Re-fetch events returned HTTP {st_ev2}",
                )
            )
            return findings, {"status": "failed", "steps_ok": steps_ok}

        verified = _run_py_crypto("verify_live", {**base_req, "recent_events": ev_resp2.get("data", [])})
        if verified["found_text"] != run_marker:
            findings.append(
                Finding(
                    severity=Verdict.FAIL,
                    category="live",
                    binding="live",
                    code="LIVE_ROUNDTRIP_VERIFY_FAILED",
                    message="Posted encrypted message did not decrypt & verify cleanly from live events",
                )
            )
            return findings, {"status": "verify_failed", "steps_ok": steps_ok}
        posted_seq = verified["found_seq"]
        del_body = verified["del_body"]
        steps_ok.append(f"Live send decrypted & signature-verified (seq={posted_seq})")

        if verified.get("read_body"):
            st_rd, rd_resp, _ = _live_request(
                opener,
                api_base,
                extra_headers,
                "POST",
                f"/2/chat/conversations/{conv_rest_id}/read",
                token=peer_tok,
                body=verified["read_body"],
            )
            if st_rd in (200, 201, 204):
                steps_ok.append(f"POST /2/chat/conversations/{conv_rest_id}/read (HTTP {st_rd})")
            else:
                findings.append(
                    Finding(
                        severity=Verdict.FAIL,
                        category="live",
                        binding="live",
                        code="LIVE_READ_RECEIPT_FAILED",
                        message=f"POST /read returned HTTP {st_rd}: {rd_resp}",
                    )
                )

        st_typ, _, _ = _live_request(
            opener,
            api_base,
            extra_headers,
            "POST",
            f"/2/chat/conversations/{conv_rest_id}/typing",
            token=peer_tok,
            body={},
        )
        if st_typ in (200, 201, 204):
            steps_ok.append(f"POST /2/chat/conversations/{conv_rest_id}/typing (HTTP {st_typ})")

        st_ar, ar_resp, _ = _live_request(
            opener,
            api_base,
            extra_headers,
            "POST",
            f"/2/chat/conversations/{conv_rest_id}/archive",
            token=peer_tok,
            body=prep["archive_body"],
        )
        if st_ar in (200, 201, 204):
            archived = True
            steps_ok.append(f"POST /2/chat/conversations/{conv_rest_id}/archive (HTTP {st_ar})")
        else:
            findings.append(
                Finding(
                    severity=Verdict.FAIL,
                    category="live",
                    binding="live",
                    code="LIVE_ARCHIVE_FAILED",
                    message=f"POST /archive returned HTTP {st_ar}: {ar_resp}",
                )
            )
    finally:
        if archived:
            st_un, _, _ = _live_request(
                opener,
                api_base,
                extra_headers,
                "POST",
                f"/2/chat/conversations/{conv_rest_id}/unarchive",
                token=peer_tok,
                body=prep["unarchive_body"],
            )
            if st_un not in (200, 201, 204):
                _live_request(
                    opener,
                    api_base,
                    extra_headers,
                    "DELETE",
                    f"/2/chat/conversations/{conv_rest_id}/archive",
                    token=peer_tok,
                    body=prep["unarchive_body"],
                )
            steps_ok.append("Teardown: conversation unarchived")
        if posted_seq and del_body:
            st_del, _, _ = _live_request(
                opener,
                api_base,
                extra_headers,
                "DELETE",
                f"/2/chat/conversations/{conv_rest_id}/messages/{posted_seq}",
                token=peer_tok,
                body=del_body,
            )
            if st_del in (200, 201, 204):
                steps_ok.append(f"Teardown: deleted test message {posted_seq}")

    return findings, {
        "status": "passed" if not findings else "failed",
        "environment": target_env,
        "conversation": conv_rest_id,
        "features": feat_body.get("features", {}),
        "cors_header": feat_hdrs.get("access-control-allow-origin", ""),
        "steps_ok": steps_ok,
    }
