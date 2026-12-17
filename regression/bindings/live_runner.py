#!/usr/bin/env python3
"""Binding-agnostic live X API E2E runner.

Drives real test accounts against the X API through ANY chat-xdk binding's
`live-worker` JSON-RPC subprocess (Rust, Python, JS Node, JS Browser, Go,
PHP, JVM, .NET, Ruby), exercising 1:1 + group, direct + connected-app,
sends, media, actions, key changes, and strict recipient-side verification
with `reject_unverified=true`.

Reads its run configuration (API base, routing headers, tokens, user keys,
worker command) from stdin JSON (never printing secrets) and outputs a
structured JSON list of observed case results for evaluation against the
declarative expected-behavior table.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import random
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from typing import Any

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
    return min(max_delay, 1.0 * (2**attempt)) + jitter_fn()


def _build_opener(proxy: str) -> urllib.request.OpenerDirector:
    if proxy:
        for k in ("NO_PROXY", "no_proxy"):
            cur = os.environ.get(k, "")
            if cur:
                parts = [p for p in cur.split(",") if p.strip() not in (".x.com", "api.x.com")]
                os.environ[k] = ",".join(parts)
        return urllib.request.build_opener(urllib.request.ProxyHandler({"https": proxy, "http": proxy}))
    return urllib.request.build_opener()


class ApiClient:
    def __init__(
        self,
        api_base: str,
        extra_headers: dict[str, str],
        proxy: str,
        *,
        max_attempts: int = 5,
        sleep_fn: Callable[[float], None] = time.sleep,
        opener: urllib.request.OpenerDirector | None = None,
    ) -> None:
        self.api_base = api_base.rstrip("/")
        self.extra_headers = dict(extra_headers)
        self.opener = opener if opener is not None else _build_opener(proxy)
        self.max_attempts = max(1, max_attempts)
        self.sleep_fn = sleep_fn

    def call(
        self,
        token: str | None,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        raw_binary: bool = False,
        multipart_bytes: tuple[str, bytes] | None = None,
    ) -> dict[str, Any]:
        assert path.startswith("/2/"), f"Refusing non-/2/ path: {path}"
        url = f"{self.api_base}{path}"
        headers = {"Accept": "application/json", **self.extra_headers}
        if token:
            headers["Authorization"] = f"Bearer {token}"

        data: bytes | None = None
        if multipart_bytes is not None:
            field_name, payload_bytes = multipart_bytes
            boundary = f"----chatxdk{secrets.token_hex(8)}"
            headers["Content-Type"] = f"multipart/form-data; boundary={boundary}"
            data = (
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="{field_name}"; filename="chunk.bin"\r\n'
                f"Content-Type: application/octet-stream\r\n\r\n"
            ).encode("utf-8") + payload_bytes + f"\r\n--{boundary}--\r\n".encode("utf-8")
        elif body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode("utf-8")

        retry_statuses = (
            _RETRYABLE_READ_STATUSES if method.upper() in ("GET", "HEAD") else _RETRYABLE_WRITE_STATUSES
        )
        last_transport_err: str = ""
        for attempt in range(self.max_attempts):
            req = urllib.request.Request(url, data=data, method=method, headers=headers)
            try:
                with self.opener.open(req, timeout=25) as resp:
                    trace_id = resp.headers.get("x-transaction-id") or resp.headers.get("x-b3-traceid") or "-"
                    hdrs = {k.lower(): v for k, v in resp.headers.items()}
                    raw = resp.read()
                    if raw_binary:
                        return {"status": resp.status, "ok": True, "trace_id": trace_id, "bytes": raw, "headers": hdrs}
                    txt = raw.decode("utf-8", errors="replace")
                    parsed = json.loads(txt) if txt.strip() else {}
                    return {"status": resp.status, "ok": True, "trace_id": trace_id, "json": parsed, "headers": hdrs}
            except urllib.error.HTTPError as exc:
                trace_id = (
                    (exc.headers.get("x-transaction-id") if exc.headers else None)
                    or (exc.headers.get("x-b3-traceid") if exc.headers else None)
                    or "-"
                )
                hdrs = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
                txt = exc.read().decode("utf-8", errors="replace")
                if exc.code in retry_statuses and attempt + 1 < self.max_attempts:
                    self.sleep_fn(_compute_retry_delay(attempt, exc.code, hdrs))
                    continue
                try:
                    parsed = json.loads(txt) if txt.strip() else {}
                except json.JSONDecodeError:
                    parsed = {"raw": txt[:300]}
                return {"status": exc.code, "ok": False, "trace_id": trace_id, "json": parsed, "headers": hdrs}
            except _RETRYABLE_TRANSPORT_ERRORS as exc:
                last_transport_err = f"{type(exc).__name__}: {exc}"
                if attempt + 1 < self.max_attempts:
                    self.sleep_fn(_compute_retry_delay(attempt, None))
                    continue
                return {
                    "status": 0,
                    "ok": False,
                    "trace_id": "-",
                    "json": {"detail": f"transport error after {self.max_attempts} attempts: {last_transport_err}"},
                    "headers": {},
                }
        return {"status": 0, "ok": False, "trace_id": "-", "json": {"detail": last_transport_err}, "headers": {}}


class BindingWorker:
    """Line-delimited JSON-RPC client driving one binding's `live-worker` subprocess."""

    def __init__(self, binding_name: str, cmd: list[str], cwd: str, env: dict[str, str]) -> None:
        self.binding_name = binding_name
        self.proc = subprocess.Popen(
            cmd,
            cwd=cwd,
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )

    def call(self, op: str, **kwargs: Any) -> dict[str, Any]:
        assert self.proc.stdin is not None and self.proc.stdout is not None
        payload = {"op": op, **kwargs}
        self.proc.stdin.write(json.dumps(payload) + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        if not line:
            stderr_tail = self.proc.stderr.read()[-1500:] if self.proc.stderr else ""
            raise RuntimeError(f"{self.binding_name} live-worker exited unexpectedly during '{op}': {stderr_tail}")
        resp = json.loads(line)
        if not resp.get("ok"):
            raise RuntimeError(f"{self.binding_name} worker op '{op}' failed: {resp.get('error')}")
        return resp.get("result") or {}

    def close(self) -> None:
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
        except Exception:
            pass
        try:
            self.proc.wait(timeout=10)
        except Exception:
            self.proc.kill()


def _err_snippet(resp: dict[str, Any]) -> str:
    j = resp.get("json") or {}
    if isinstance(j.get("errors"), list) and j["errors"]:
        e = j["errors"][0]
        if isinstance(e, dict):
            return f"{e.get('title') or e.get('type') or ''} {e.get('detail') or e.get('message') or ''}".strip()[:220]
    if j.get("detail") or j.get("title"):
        return f"{j.get('title', '')}: {j.get('detail', '')}".strip(": ")[:220]
    return str(j)[:220]


def _has_api_errors(resp: dict[str, Any]) -> bool:
    if not resp.get("ok"):
        return True
    j = resp.get("json")
    return isinstance(j, dict) and bool(j.get("errors"))


def _fetch_public_keys(
    api: ApiClient,
    token: str,
    user_ids: list[str],
    *,
    tries: int = 3,
    delay_s: float = 1.5,
) -> tuple[dict[str, Any], dict[str, list[dict[str, Any]]]]:
    q = urllib.parse.urlencode({"ids": ",".join(user_ids)})
    expected_ids = {str(u) for u in user_ids}
    res: dict[str, Any] = {"status": 0, "ok": False, "trace_id": "-", "json": {}, "headers": {}}
    by_user: dict[str, list[dict[str, Any]]] = {}
    for attempt in range(max(1, tries)):
        res = api.call(token, "GET", f"/2/users/public_keys?{q}")
        by_user = {}
        for rec in (res.get("json") or {}).get("data", []):
            uid = str(rec.get("user_id") or "")
            if uid:
                by_user.setdefault(uid, []).append(rec)
        if not _has_api_errors(res) and expected_ids.issubset(by_user.keys()):
            return res, by_user
        if attempt + 1 < tries:
            api.sleep_fn(delay_s * (attempt + 1))
    return res, by_user


def _verify_recipient_keys(
    api: ApiClient,
    worker: BindingWorker,
    recipient_token: str,
    recipient_user_id: str,
    recipient_key_version: str,
    recipient_private_keys_b64: str,
    pks_by_user: dict[str, list[dict[str, Any]]],
    rest_conv_id: str,
    expected_key_version: str | None = None,
    tries: int = 6,
    delay_s: float = 0.6,
    retry_404: bool = False,
) -> tuple[dict[str, Any], bool, str]:
    """Cold-start a fresh direct-mode recipient Chat with reject_unverified=True and verify every CKCE from /keys."""
    last_kres: dict[str, Any] = {"status": 0, "trace_id": "-"}
    last_note = "GET /keys did not return expected key"
    fatal_statuses = (400, 401, 403) if retry_404 else (400, 401, 403, 404)

    for attempt in range(max(1, tries)):
        kres = api.call(recipient_token, "GET", f"/2/chat/conversations/{rest_conv_id}/keys")
        last_kres = kres
        if _has_api_errors(kres):
            last_note = f"GET /keys failed: {_err_snippet(kres)}"
            if kres["status"] in fatal_statuses or attempt + 1 >= tries:
                return kres, False, last_note
            api.sleep_fn(delay_s)
            continue

        raw_events = [row["encoded_event"] for row in (kres.get("json") or {}).get("data", []) if row.get("encoded_event")]
        if not raw_events:
            last_note = "GET /keys returned 0 key events"
            if attempt + 1 < tries:
                api.sleep_fn(delay_s)
                continue
            return kres, False, last_note

        fresh_id = worker.call(
            "create_chat",
            user_id=recipient_user_id,
            key_version=recipient_key_version,
            private_keys_b64=recipient_private_keys_b64,
            public_keys=pks_by_user,
            reject_unverified=True,
        )["chat_id"]
        try:
            dec = worker.call("decrypt_events", chat_id=fresh_id, events=raw_events)
        finally:
            worker.call("close_chat", chat_id=fresh_id)

        keys_map = dec.get("conversation_keys", {}).get("keys", {})
        unv = dec.get("unverified_key_changes", {})
        undec = dec.get("undecryptable_key_changes", {})
        errs = dec.get("errors", {})
        unv_items = list(unv.values()) if isinstance(unv, dict) else list(unv)
        undec_items = list(undec.values()) if isinstance(undec, dict) else list(undec)

        last_note = (
            f"keys={len(keys_map)} unverified={json.dumps(unv)[:160]} "
            f"undecryptable={json.dumps(undec)[:120]} errors={json.dumps(errs)[:200]}"
        )

        if unv_items or errs:
            return kres, False, last_note

        if expected_key_version:
            dropped_target = any(
                str(u.get("conversation_key_version", "")) == expected_key_version
                for u in undec_items
                if isinstance(u, dict)
            )
            if dropped_target:
                return kres, False, last_note
            if expected_key_version in keys_map:
                return kres, True, last_note
            if attempt + 1 < tries:
                api.sleep_fn(delay_s)
                continue
            return kres, False, f"expected key version {expected_key_version} not observed | {last_note}"

        if len(keys_map) > 0 and not undec_items:
            return kres, True, last_note
        return kres, False, last_note

    return last_kres, False, last_note


def _wait_for_message(
    api: ApiClient,
    worker: BindingWorker,
    recipient_token: str,
    recipient_chat_id: str,
    rest_conv_id: str,
    expected_text: str,
    tries: int = 12,
    delay_s: float = 1.0,
) -> tuple[dict[str, Any], dict[str, Any] | None, str | None, str | None, dict[str, str], str]:
    last_resp: dict[str, Any] = {"status": 0, "trace_id": "-"}
    last_note = "message not found"
    last_keys: dict[str, str] = {}
    for attempt in range(tries):
        kres = api.call(recipient_token, "GET", f"/2/chat/conversations/{rest_conv_id}/keys")
        eres = api.call(recipient_token, "GET", f"/2/chat/conversations/{rest_conv_id}/events?max_results=25")
        last_resp = eres
        if _has_api_errors(eres):
            last_note = f"GET /events failed (HTTP {eres['status']}): {_err_snippet(eres)}"
            if attempt + 1 < tries:
                api.sleep_fn(delay_s)
            continue
        encoded: list[str] = []
        for k in (kres.get("json") or {}).get("data", []):
            if k.get("encoded_event"):
                encoded.append(k["encoded_event"])
        meta_ks = (eres.get("json") or {}).get("meta", {}).get("conversation_key_events", [])
        encoded.extend(k for k in meta_ks if k)
        raw_by_id: dict[str, str] = {}
        for row in (eres.get("json") or {}).get("data", []):
            ev_b64 = row.get("encoded_event")
            if ev_b64:
                encoded.append(ev_b64)
                if row.get("id"):
                    raw_by_id[str(row["id"])] = ev_b64
        if encoded:
            dec = worker.call("decrypt_events", chat_id=recipient_chat_id, events=encoded)
            last_keys = dec.get("conversation_keys", {}).get("keys", {})
            for item in dec.get("events", []):
                ev = item.get("event") or {}
                if str(ev.get("type", "")).lower() == "message":
                    content = ev.get("content") or {}
                    if content.get("text") == expected_text:
                        seq = str(ev.get("sequence_id") or ev.get("sequenceId") or "")
                        raw_ev = item.get("original_b64") or raw_by_id.get(seq)
                        return eres, ev, seq or None, raw_ev, last_keys, f"seq={seq} verified={ev.get('verified')}"
            last_note = f"events={len(dec.get('events', []))} errors={str(dec.get('errors', {}))[:160]}"
        if attempt + 1 < tries:
            api.sleep_fn(delay_s)
    return last_resp, None, None, None, last_keys, last_note


def run_all(cfg: dict[str, Any]) -> dict[str, Any]:
    api = ApiClient(cfg["api_base"], cfg.get("headers") or {}, cfg.get("proxy", ""))
    users = cfg["users"]
    client_app_id = str(cfg["client_app_id"])
    binding_name = str(cfg["binding"])
    browser_mode = bool(cfg.get("browser_mode", False))
    run_id = secrets.token_hex(4)

    observations: list[dict[str, Any]] = []

    def obs(
        case_id: str,
        status: int,
        trace_id: str,
        api_error: bool,
        recipient_verified: bool | None = None,
        note: str = "",
    ) -> None:
        observations.append(
            {
                "binding": binding_name,
                "case_id": case_id,
                "status": int(status),
                "trace_id": str(trace_id),
                "api_error": bool(api_error),
                "recipient_verified": recipient_verified,
                "note": str(note)[:300],
            }
        )

    worker = BindingWorker(
        binding_name,
        cfg["worker_cmd"],
        cfg["worker_cwd"],
        cfg["worker_env"],
    )

    peer_id = users["peer"]["id"]
    grp_id = users["grp"]["id"]
    enr_id = users["enr"]["id"]
    tok_peer = users["peer"]["token"]
    tok_grp = users["grp"]["token"]
    tok_enr = users["enr"]["token"]

    dm_pe = f"{min(int(peer_id), int(enr_id))}-{max(int(peer_id), int(enr_id))}"
    dm_pe_canon = dm_pe.replace("-", ":")
    dm_pg = f"{min(int(peer_id), int(grp_id))}-{max(int(peer_id), int(grp_id))}"
    dm_pg_canon = dm_pg.replace("-", ":")

    created_groups: list[str] = []
    chat_ids: list[str] = []

    try:
        # 0. Pre-flight metadata (shared if pre-fetched to conserve rate limits)
        shared_features = cfg.get("shared_features")
        if shared_features is not None:
            r_feat = shared_features
        else:
            r_feat = api.call(tok_peer, "GET", "/2/chat/features")
        obs(
            "meta.features",
            r_feat["status"],
            r_feat["trace_id"],
            _has_api_errors(r_feat),
            note=json.dumps((r_feat.get("json") or {}).get("data", {}))[:160],
        )

        shared_pks = cfg.get("shared_public_keys")
        if shared_pks is not None:
            r_pks, pks_by_user = shared_pks["resp"], shared_pks["by_user"]
        else:
            r_pks, pks_by_user = _fetch_public_keys(api, tok_peer, [peer_id, grp_id, enr_id])
        pks_missing = [uid for uid in (peer_id, grp_id, enr_id) if uid not in pks_by_user]
        pks_note = f"users_resolved={len(pks_by_user)}"
        if _has_api_errors(r_pks):
            pks_note += f" err={_err_snippet(r_pks)}"
        obs(
            "meta.batch_public_keys",
            r_pks["status"],
            r_pks["trace_id"],
            _has_api_errors(r_pks) or bool(pks_missing),
            note=pks_note,
        )
        if pks_missing:
            return {
                "binding": binding_name,
                "run_id": run_id,
                "observations": observations,
                "shared_features": r_feat,
                "shared_public_keys": None,
                "last_group": None,
            }

        probe_uid = cfg.get("connected_apps_probe_user_id")
        if probe_uid:
            r_probe, probe_by_user = _fetch_public_keys(api, tok_peer, [str(probe_uid)])
            recs = probe_by_user.get(str(probe_uid), [])
            apps = [a for rec in recs for a in (rec.get("connected_apps") or [])]
            obs(
                "meta.connected_apps_probe",
                r_probe["status"],
                r_probe["trace_id"],
                _has_api_errors(r_probe) or len(apps) == 0,
                note=f"connected_apps={len(apps)}",
            )

        peer_cid: str | None = None
        grp_cid: str | None = None
        enr_cid: str | None = None
        dm_pe_seq: str | None = None
        dm_pe_raw: str | None = None
        dm_pe_keys_b64: dict[str, str] = {}
        direct_gid: str | None = None
        direct_gkey_b64: str | None = None
        direct_gkey_ver: str | None = None

        if not browser_mode:
            peer_cid = worker.call(
                "create_chat",
                user_id=peer_id,
                key_version=users["peer"]["key_version"],
                private_keys_b64=users["peer"]["private_keys_b64"],
                public_keys=pks_by_user,
                reject_unverified=True,
            )["chat_id"]
            grp_cid = worker.call(
                "create_chat",
                user_id=grp_id,
                key_version=users["grp"]["key_version"],
                private_keys_b64=users["grp"]["private_keys_b64"],
                public_keys=pks_by_user,
                reject_unverified=True,
            )["chat_id"]
            enr_cid = worker.call(
                "create_chat",
                user_id=enr_id,
                key_version=users["enr"]["key_version"],
                private_keys_b64=users["enr"]["private_keys_b64"],
                public_keys=pks_by_user,
                reject_unverified=True,
            )["chat_id"]
            chat_ids.extend([peer_cid, grp_cid, enr_cid])

            # =================================================================
            # SUITE A: DIRECT MODE — 1:1 (peer <-> enr)
            # =================================================================
            ck_prep = worker.call(
                "prepare_conversation_key_change",
                chat_id=peer_cid,
                conversation_id=dm_pe_canon,
                member_ids=[peer_id, enr_id],
            )
            r_ck = api.call(tok_peer, "POST", f"/2/chat/conversations/{dm_pe}/keys", ck_prep["request_body"])
            if _has_api_errors(r_ck):
                rk_resp, rk_ok, rk_note = {"trace_id": "-"}, False, f"write failed: {_err_snippet(r_ck)}"
            else:
                rk_resp, rk_ok, rk_note = _verify_recipient_keys(
                    api,
                    worker,
                    tok_enr,
                    enr_id,
                    users["enr"]["key_version"],
                    users["enr"]["private_keys_b64"],
                    pks_by_user,
                    dm_pe,
                    expected_key_version=ck_prep["conversation_key_version"],
                    retry_404=True,
                )
            obs(
                "direct.1on1.ckce_rotate",
                r_ck["status"],
                r_ck["trace_id"],
                _has_api_errors(r_ck),
                recipient_verified=rk_ok,
                note=f"kv={ck_prep['conversation_key_version']} | recip({rk_resp['trace_id']}): {rk_note}",
            )

            # A2. Send UTF-16 message + recipient decrypt & sig verify
            msg_text = f"reg-{binding_name}-{run_id} café 🚀"
            mp1 = worker.call("encrypt_message", chat_id=peer_cid, conversation_id=dm_pe_canon, text=msg_text)
            r_msg = api.call(tok_peer, "POST", f"/2/chat/conversations/{dm_pe}/messages", mp1["request_body"])
            ev_r, ev_obj, dm_pe_seq, dm_pe_raw, dm_pe_keys_b64, wnote = _wait_for_message(
                api, worker, tok_enr, enr_cid, dm_pe, msg_text
            )
            obs(
                "direct.1on1.send_text_utf16",
                r_msg["status"],
                r_msg["trace_id"],
                _has_api_errors(r_msg),
                recipient_verified=bool(ev_obj and ev_obj.get("verified")),
                note=f"recip({ev_r['trace_id']}): {wnote}",
            )

            # A2b. Strict reject_unverified check against real live event from GET /events
            if dm_pe_raw:
                strict_res = worker.call(
                    "decrypt_event_strict",
                    event_b64=dm_pe_raw,
                    conversation_keys=dm_pe_keys_b64,
                )
                obs(
                    "direct.1on1.reject_unverified",
                    200,
                    ev_r["trace_id"],
                    not bool(strict_res.get("rejected")),
                    recipient_verified=bool(strict_res.get("rejected")),
                    note=f"rejected={strict_res.get('rejected')} err={str(strict_res.get('error'))[:120]}",
                )
            else:
                obs(
                    "direct.1on1.reject_unverified",
                    0,
                    "-",
                    True,
                    recipient_verified=False,
                    note="no live event captured to test reject_unverified",
                )

            # A3. Encrypted media upload + send + recipient download & decrypt
            media_pt = bytes(((i * 37 + 11) & 0xFF) for i in range(1024))
            enc_size = int(worker.call("encrypted_file_size", plaintext_size=len(media_pt))["encrypted_size"])
            r_init = api.call(
                tok_peer,
                "POST",
                "/2/chat/media/upload/initialize",
                {"conversation_id": dm_pe_canon, "total_bytes": enc_size},
            )
            media_ok = False
            media_note = _err_snippet(r_init)
            media_status = r_init["status"]
            media_trace = r_init["trace_id"]
            if not _has_api_errors(r_init):
                udata = (r_init.get("json") or {}).get("data", {})
                sess_id = udata.get("session_id")
                mhk = udata.get("media_hash_key")
                if sess_id and mhk:
                    m_txt = f"reg-media-{binding_name}-{run_id}"
                    mp = worker.call(
                        "encrypt_message",
                        chat_id=peer_cid,
                        conversation_id=dm_pe_canon,
                        text=m_txt,
                        attachments=[
                            {
                                "attachment_type": "media",
                                "media_hash_key": mhk,
                                "width": 64,
                                "height": 64,
                                "filesize_bytes": enc_size,
                                "filename": "reg.bin",
                                "media_type": 5,
                                "plaintext_sha256": base64.b64encode(hashlib.sha256(media_pt).digest()).decode("ascii"),
                            }
                        ],
                    )
                    enc_b64 = worker.call(
                        "encrypt_file",
                        chat_id=peer_cid,
                        plaintext_b64=base64.b64encode(media_pt).decode("ascii"),
                        event_b64=mp["event_b64"],
                        media_hash_key=mhk,
                    )["ciphertext_b64"]
                    r_app = api.call(
                        tok_peer,
                        "POST",
                        f"/2/chat/media/upload/{sess_id}/append",
                        {
                            "conversation_id": dm_pe_canon,
                            "media_hash_key": mhk,
                            "segment_index": "0",
                            "media": enc_b64,
                        },
                    )
                    r_fin = api.call(
                        tok_peer,
                        "POST",
                        f"/2/chat/media/upload/{sess_id}/finalize",
                        {
                            "conversation_id": dm_pe_canon,
                            "media_hash_key": mhk,
                            "num_parts": "1",
                        },
                    )
                    r_msend = api.call(tok_peer, "POST", f"/2/chat/conversations/{dm_pe}/messages", mp["request_body"])
                    media_status = r_msend["status"]
                    media_trace = r_msend["trace_id"]
                    if not _has_api_errors(r_app) and not _has_api_errors(r_fin) and not _has_api_errors(r_msend):
                        ev_m, ev_mobj, _, raw_m, ckm_m, _ = _wait_for_message(
                            api, worker, tok_enr, enr_cid, dm_pe, m_txt
                        )
                        r_dl = api.call(tok_enr, "GET", f"/2/chat/media/{dm_pe}/{mhk}", raw_binary=True)
                        if ev_mobj and raw_m and r_dl.get("ok"):
                            try:
                                dec_b64 = worker.call(
                                    "decrypt_file",
                                    chat_id=enr_cid,
                                    ciphertext_b64=base64.b64encode(r_dl["bytes"]).decode("ascii"),
                                    event_b64=raw_m,
                                    conversation_keys=ckm_m,
                                    media_hash_key=mhk,
                                )["plaintext_b64"]
                                dec_m = base64.b64decode(dec_b64)
                                media_ok = dec_m == media_pt and bool(ev_mobj.get("verified"))
                                media_note = f"dl={r_dl['status']} verified={ev_mobj.get('verified')} match={dec_m == media_pt}"
                            except Exception as exc:
                                media_ok = False
                                media_note = f"dl={r_dl['status']} decrypt_file failed: {exc}"
                        else:
                            media_note = f"dl={r_dl.get('status')} ev_found={bool(ev_mobj)}"
                    else:
                        media_note = f"app={r_app['status']}({_err_snippet(r_app)}) fin={r_fin['status']}({_err_snippet(r_fin)}) send={r_msend['status']}"
            obs("direct.1on1.send_media", media_status, media_trace, not media_ok, recipient_verified=media_ok, note=media_note)

            # A4. Reply (enr -> peer) + recipient verify
            if dm_pe_raw:
                rep_txt = f"reg-reply-{binding_name}-{run_id}"
                p_rep = worker.call(
                    "encrypt_reply",
                    chat_id=enr_cid,
                    conversation_id=dm_pe_canon,
                    text=rep_txt,
                    reply_to_event=dm_pe_raw,
                )
                r_rep = api.call(tok_enr, "POST", f"/2/chat/conversations/{dm_pe}/messages", p_rep["request_body"])
                ev_rep, ev_repobj, _, _, _, rnote = _wait_for_message(api, worker, tok_peer, peer_cid, dm_pe, rep_txt)
                obs(
                    "direct.1on1.send_reply",
                    r_rep["status"],
                    r_rep["trace_id"],
                    _has_api_errors(r_rep),
                    recipient_verified=bool(ev_repobj and ev_repobj.get("verified")),
                    note=f"recip({ev_rep['trace_id']}): {rnote}",
                )

                # A5. Reaction add/remove + edit
                r_rx1 = api.call(
                    tok_enr,
                    "POST",
                    f"/2/chat/conversations/{dm_pe}/messages",
                    worker.call("encrypt_reaction", chat_id=enr_cid, target_event=dm_pe_raw, emoji="🔥", add=True)["request_body"],
                )
                obs("direct.1on1.reaction_add", r_rx1["status"], r_rx1["trace_id"], _has_api_errors(r_rx1), note=_err_snippet(r_rx1))

                r_rx2 = api.call(
                    tok_enr,
                    "POST",
                    f"/2/chat/conversations/{dm_pe}/messages",
                    worker.call("encrypt_reaction", chat_id=enr_cid, target_event=dm_pe_raw, emoji="🔥", add=False)["request_body"],
                )
                obs("direct.1on1.reaction_remove", r_rx2["status"], r_rx2["trace_id"], _has_api_errors(r_rx2), note=_err_snippet(r_rx2))

                r_ed = api.call(
                    tok_peer,
                    "POST",
                    f"/2/chat/conversations/{dm_pe}/messages",
                    worker.call("encrypt_edit", chat_id=peer_cid, text=f"reg-edited-{run_id}", target_event=dm_pe_raw)["request_body"],
                )
                obs("direct.1on1.edit_message", r_ed["status"], r_ed["trace_id"], _has_api_errors(r_ed), note=_err_snippet(r_ed))

            # A6. Delete for self & delete for all
            for case_id, del_all in [("direct.1on1.delete_for_self", False), ("direct.1on1.delete_for_all", True)]:
                t_txt = f"reg-del-{del_all}-{binding_name}-{run_id}"
                p_t = worker.call("encrypt_message", chat_id=peer_cid, conversation_id=dm_pe_canon, text=t_txt)
                api.call(tok_peer, "POST", f"/2/chat/conversations/{dm_pe}/messages", p_t["request_body"])
                _, _, t_seq, _, _, _ = _wait_for_message(api, worker, tok_enr, enr_cid, dm_pe, t_txt)
                if t_seq:
                    p_del = worker.call(
                        "prepare_message_delete",
                        chat_id=peer_cid,
                        conversation_id=dm_pe_canon,
                        sequence_ids=[t_seq],
                        delete_for_all=del_all,
                    )
                    r_del = api.call(tok_peer, "POST", f"/2/chat/conversations/{dm_pe}/messages/delete", p_del["request_body"])
                    obs(case_id, r_del["status"], r_del["trace_id"], _has_api_errors(r_del), note=f"seq={t_seq} {_err_snippet(r_del)}")
                else:
                    obs(case_id, 0, "-", True, note="target message not observed before delete")

            # A7. Direct 1:1 settings & state actions
            direct_1on1_steps = [
                ("direct.1on1.archive", "POST", f"/2/chat/conversations/{dm_pe}/archive", worker.call("prepare_conversation_archive", chat_id=peer_cid, conversation_id=dm_pe_canon, archived=True)["request_body"]),
                ("direct.1on1.unarchive", "POST", f"/2/chat/conversations/{dm_pe}/unarchive", worker.call("prepare_conversation_archive", chat_id=peer_cid, conversation_id=dm_pe_canon, archived=False)["request_body"]),
                ("direct.1on1.message_ttl_set", "PUT", f"/2/chat/conversations/{dm_pe}/message_ttl", worker.call("prepare_message_ttl_change", chat_id=peer_cid, conversation_id=dm_pe_canon, ttl_msec=86400000)["request_body"]),
                ("direct.1on1.message_ttl_remove", "POST", f"/2/chat/conversations/{dm_pe}/message_ttl/remove", worker.call("prepare_message_ttl_remove", chat_id=peer_cid, conversation_id=dm_pe_canon)["request_body"]),
                ("direct.1on1.screen_capture_detection_on", "PUT", f"/2/chat/conversations/{dm_pe}/screen_capture", worker.call("prepare_screen_capture", chat_id=peer_cid, conversation_id=dm_pe_canon, change="DetectionEnabled")["request_body"]),
                ("direct.1on1.screen_capture_detection_off", "PUT", f"/2/chat/conversations/{dm_pe}/screen_capture", worker.call("prepare_screen_capture", chat_id=peer_cid, conversation_id=dm_pe_canon, change="DetectionDisabled")["request_body"]),
                ("direct.1on1.screen_capture_blocking_on", "PUT", f"/2/chat/conversations/{dm_pe}/screen_capture", worker.call("prepare_screen_capture", chat_id=peer_cid, conversation_id=dm_pe_canon, change="BlockingEnabled")["request_body"]),
                ("direct.1on1.screen_capture_blocking_off", "PUT", f"/2/chat/conversations/{dm_pe}/screen_capture", worker.call("prepare_screen_capture", chat_id=peer_cid, conversation_id=dm_pe_canon, change="BlockingDisabled")["request_body"]),
                ("direct.1on1.mute", "POST", f"/2/chat/conversations/{dm_pe}/mute", worker.call("prepare_conversation_mute", chat_id=peer_cid, conversation_id=dm_pe_canon, muted=True)["request_body"]),
                ("direct.1on1.unmute", "POST", f"/2/chat/conversations/{dm_pe}/unmute", worker.call("prepare_conversation_mute", chat_id=peer_cid, conversation_id=dm_pe_canon, muted=False)["request_body"]),
                ("direct.1on1.mark_read", "POST", f"/2/chat/conversations/{dm_pe}/read", worker.call("prepare_mark_conversation_read", chat_id=peer_cid, conversation_id=dm_pe_canon, seen_until_sequence_id=dm_pe_seq or "1")["request_body"]),
                ("direct.1on1.mark_unread", "POST", f"/2/chat/conversations/{dm_pe}/unread", {"seen_until_sequence_id": dm_pe_seq or "1"}),
                ("direct.1on1.typing", "POST", f"/2/chat/conversations/{dm_pe}/typing", {}),
            ]
            for cid, meth, url, body in direct_1on1_steps:
                rr = api.call(tok_peer, meth, url, body)
                obs(cid, rr["status"], rr["trace_id"], _has_api_errors(rr), note=_err_snippet(rr))

            # =================================================================
            # SUITE B: DIRECT MODE — GROUPS (peer, grp, enr)
            # =================================================================
            r_ginit = api.call(tok_peer, "POST", "/2/chat/conversations/group/initialize", {})
            direct_gid = (r_ginit.get("json") or {}).get("data", {}).get("conversation_id")
            obs("direct.group.initialize", r_ginit["status"], r_ginit["trace_id"], _has_api_errors(r_ginit) or not direct_gid, note=str(direct_gid))

            if direct_gid:
                created_groups.append(direct_gid)
                pgc = worker.call(
                    "prepare_group_create",
                    chat_id=peer_cid,
                    conversation_id=direct_gid,
                    member_ids=[peer_id, grp_id, enr_id],
                    admin_ids=[peer_id],
                    title=f"reg-{binding_name}-{run_id}",
                )
                direct_gkey_b64 = pgc["conversation_key_b64"]
                direct_gkey_ver = pgc["conversation_key_version"]
                r_gc = api.call(tok_peer, "POST", "/2/chat/conversations/group", pgc["request_body"])
                if _has_api_errors(r_gc):
                    gk_r, gk_ok, gk_note = {"trace_id": "-"}, False, f"write failed: {_err_snippet(r_gc)}"
                else:
                    gk_r, gk_ok, gk_note = _verify_recipient_keys(
                        api,
                        worker,
                        tok_grp,
                        grp_id,
                        users["grp"]["key_version"],
                        users["grp"]["private_keys_b64"],
                        pks_by_user,
                        direct_gid,
                        expected_key_version=direct_gkey_ver,
                        tries=8,
                        delay_s=0.8,
                        retry_404=True,
                    )
                obs(
                    "direct.group.create",
                    r_gc["status"],
                    r_gc["trace_id"],
                    _has_api_errors(r_gc),
                    recipient_verified=gk_ok,
                    note=f"id={direct_gid} | recip({gk_r['trace_id']}): {gk_note}",
                )

                gtxt = f"reg-grp-{binding_name}-{run_id}"
                pgm = worker.call("encrypt_message", chat_id=peer_cid, conversation_id=direct_gid, text=gtxt)
                r_gm = api.call(tok_peer, "POST", f"/2/chat/conversations/{direct_gid}/messages", pgm["request_body"])
                ev_g, ev_gobj, g_seq, _, _, gnote = _wait_for_message(api, worker, tok_grp, grp_cid, direct_gid, gtxt)
                obs(
                    "direct.group.send_message",
                    r_gm["status"],
                    r_gm["trace_id"],
                    _has_api_errors(r_gm),
                    recipient_verified=bool(ev_gobj and ev_gobj.get("verified")),
                    note=f"recip({ev_g['trace_id']}): {gnote}",
                )

                inv_tok = secrets.token_urlsafe(8).replace("-", "a").replace("_", "b")[:10]
                direct_grp_steps = [
                    ("direct.group.edit_title", "PUT", f"/2/chat/conversations/{direct_gid}", worker.call("prepare_group_title_change", chat_id=peer_cid, conversation_id=direct_gid, new_title=f"reg-title-{run_id}")["request_body"]),
                    ("direct.group.edit_description", "PUT", f"/2/chat/conversations/{direct_gid}", worker.call("prepare_group_description_change", chat_id=peer_cid, conversation_id=direct_gid, new_description=f"reg-desc-{run_id}")["request_body"]),
                    ("direct.group.add_admins", "POST", f"/2/chat/conversations/{direct_gid}/admins", worker.call("prepare_group_admins_add", chat_id=peer_cid, conversation_id=direct_gid, user_ids=[grp_id])["request_body"]),
                    ("direct.group.remove_admins", "POST", f"/2/chat/conversations/{direct_gid}/admins/remove", worker.call("prepare_group_admins_remove", chat_id=peer_cid, conversation_id=direct_gid, user_ids=[grp_id])["request_body"]),
                    ("direct.group.invite_enable", "POST", f"/2/chat/conversations/{direct_gid}/invite", worker.call("prepare_group_invite_enable", chat_id=peer_cid, conversation_id=direct_gid, invite_url=f"https://x.com/i/chat/group_join/{direct_gid}/{inv_tok}")["request_body"]),
                    ("direct.group.invite_disable", "POST", f"/2/chat/conversations/{direct_gid}/invite/disable", worker.call("prepare_group_invite_disable", chat_id=peer_cid, conversation_id=direct_gid)["request_body"]),
                ]
                for cid, meth, url, body in direct_grp_steps:
                    rr = api.call(tok_peer, meth, url, body)
                    obs(cid, rr["status"], rr["trace_id"], _has_api_errors(rr), note=_err_snippet(rr))

                if g_seq:
                    pgd = worker.call("prepare_message_delete", chat_id=peer_cid, conversation_id=direct_gid, sequence_ids=[g_seq], delete_for_all=True)
                    r_gd = api.call(tok_peer, "POST", f"/2/chat/conversations/{direct_gid}/messages/delete", pgd["request_body"])
                    obs("direct.group.delete_for_all", r_gd["status"], r_gd["trace_id"], _has_api_errors(r_gd), note=_err_snippet(r_gd))

                prm = worker.call(
                    "prepare_group_members_remove",
                    chat_id=peer_cid,
                    conversation_id=direct_gid,
                    user_ids=[enr_id],
                    remaining_member_ids=[peer_id, grp_id],
                    title=f"reg-title-{run_id}",
                    description=f"reg-desc-{run_id}",
                )
                direct_gkey_b64 = prm["conversation_key_b64"]
                direct_gkey_ver = prm["conversation_key_version"]
                r_rm = api.call(tok_peer, "POST", f"/2/chat/conversations/{direct_gid}/members/remove", prm["request_body"])
                if _has_api_errors(r_rm):
                    rk_r, rk_ok, rk_note = {"trace_id": "-"}, False, f"write failed: {_err_snippet(r_rm)}"
                else:
                    rk_r, rk_ok, rk_note = _verify_recipient_keys(
                        api,
                        worker,
                        tok_grp,
                        grp_id,
                        users["grp"]["key_version"],
                        users["grp"]["private_keys_b64"],
                        pks_by_user,
                        direct_gid,
                        expected_key_version=direct_gkey_ver,
                    )
                obs(
                    "direct.group.remove_members",
                    r_rm["status"],
                    r_rm["trace_id"],
                    _has_api_errors(r_rm),
                    recipient_verified=rk_ok,
                    note=f"kv={direct_gkey_ver} | {_err_snippet(r_rm)} | recip({rk_r['trace_id']}): {rk_note}",
                )

                pam = worker.call(
                    "prepare_group_members_change",
                    chat_id=peer_cid,
                    conversation_id=direct_gid,
                    new_member_ids=[enr_id],
                    current_member_ids=[peer_id, grp_id],
                    current_admin_ids=[peer_id],
                    current_pending_member_ids=[],
                    current_title=f"reg-title-{run_id}",
                    current_description=f"reg-desc-{run_id}",
                )
                direct_gkey_b64 = pam["conversation_key_b64"]
                direct_gkey_ver = pam["conversation_key_version"]
                r_am = api.call(tok_peer, "POST", f"/2/chat/conversations/{direct_gid}/members", pam["request_body"])
                if _has_api_errors(r_am):
                    ak_r, ak_ok, ak_note = {"trace_id": "-"}, False, f"write failed: {_err_snippet(r_am)}"
                else:
                    ak_r, ak_ok, ak_note = _verify_recipient_keys(
                        api,
                        worker,
                        tok_enr,
                        enr_id,
                        users["enr"]["key_version"],
                        users["enr"]["private_keys_b64"],
                        pks_by_user,
                        direct_gid,
                        expected_key_version=direct_gkey_ver,
                        tries=8,
                        delay_s=0.8,
                        retry_404=True,
                    )
                obs(
                    "direct.group.add_members",
                    r_am["status"],
                    r_am["trace_id"],
                    _has_api_errors(r_am),
                    recipient_verified=ak_ok,
                    note=f"kv={direct_gkey_ver} | {_err_snippet(r_am)} | recip({ak_r['trace_id']}): {ak_note}",
                )
        else:
            # Use a direct-mode helper worker (if supplied) to ensure dm_pe has at least one live event
            # for reject_unverified and to create 1 fresh temporary group + seed 2 messages so js_browser
            # genuinely runs all 23 connected-app group cases.
            helper_cmd = cfg.get("helper_worker_cmd")
            live_ev_b64: str | None = None
            eres_b = api.call(tok_enr, "GET", f"/2/chat/conversations/{dm_pe}/events?max_results=5")
            live_ev_b64 = next(
                (row["encoded_event"] for row in (eres_b.get("json") or {}).get("data", []) if row.get("encoded_event")),
                None,
            )
            if helper_cmd:
                helper = BindingWorker("helper", helper_cmd, cfg["helper_worker_cwd"], cfg["helper_worker_env"])
                try:
                    h_peer = helper.call(
                        "create_chat",
                        user_id=peer_id,
                        key_version=users["peer"]["key_version"],
                        private_keys_b64=users["peer"]["private_keys_b64"],
                        public_keys=pks_by_user,
                        reject_unverified=True,
                    )["chat_id"]
                    if not live_ev_b64:
                        h_ck = helper.call(
                            "prepare_conversation_key_change",
                            chat_id=h_peer,
                            conversation_id=dm_pe_canon,
                            member_ids=[peer_id, enr_id],
                        )
                        api.call(tok_peer, "POST", f"/2/chat/conversations/{dm_pe}/keys", h_ck["request_body"])
                        h_msg = helper.call("encrypt_message", chat_id=h_peer, conversation_id=dm_pe_canon, text=f"reg-browser-seed-{run_id}")
                        api.call(tok_peer, "POST", f"/2/chat/conversations/{dm_pe}/messages", h_msg["request_body"])
                        for _ in range(5):
                            eres_b = api.call(tok_enr, "GET", f"/2/chat/conversations/{dm_pe}/events?max_results=5")
                            live_ev_b64 = next(
                                (row["encoded_event"] for row in (eres_b.get("json") or {}).get("data", []) if row.get("encoded_event")),
                                None,
                            )
                            if live_ev_b64:
                                break
                            time.sleep(0.6)
                    r_hginit = api.call(tok_peer, "POST", "/2/chat/conversations/group/initialize", {})
                    h_gid = (r_hginit.get("json") or {}).get("data", {}).get("conversation_id")
                    if h_gid:
                        h_gc = helper.call(
                            "prepare_group_create",
                            chat_id=h_peer,
                            conversation_id=h_gid,
                            member_ids=[peer_id, grp_id, enr_id],
                            admin_ids=[peer_id],
                            title=f"reg-browser-helper-{run_id}",
                        )
                        r_hgc = api.call(tok_peer, "POST", "/2/chat/conversations/group", h_gc["request_body"])
                        if not _has_api_errors(r_hgc):
                            direct_gid = h_gid
                            direct_gkey_b64 = h_gc["conversation_key_b64"]
                            direct_gkey_ver = h_gc["conversation_key_version"]
                            b_dself = f"reg-br-delself-{run_id}"
                            b_dall = f"reg-br-delall-{run_id}"
                            api.call(tok_peer, "POST", f"/2/chat/conversations/{h_gid}/messages", helper.call("encrypt_message", chat_id=h_peer, conversation_id=h_gid, text=b_dself)["request_body"])
                            api.call(tok_peer, "POST", f"/2/chat/conversations/{h_gid}/messages", helper.call("encrypt_message", chat_id=h_peer, conversation_id=h_gid, text=b_dall)["request_body"])
                            _, _, h_dself_seq, _, _, _ = _wait_for_message(api, helper, tok_peer, h_peer, h_gid, b_dself)
                            _, _, h_dall_seq, _, _, _ = _wait_for_message(api, helper, tok_peer, h_peer, h_gid, b_dall)
                            cfg["shared_group"] = {
                                "conversation_id": h_gid,
                                "conversation_key_b64": direct_gkey_b64,
                                "conversation_key_version": direct_gkey_ver,
                                "g_dself_seq": h_dself_seq,
                                "g_dall_seq": h_dall_seq,
                            }
                finally:
                    helper.close()

            if live_ev_b64:
                strict_b = worker.call("decrypt_event_strict", event_b64=live_ev_b64, conversation_keys={})
                obs(
                    "connected_app.browser.reject_unverified",
                    200,
                    eres_b["trace_id"],
                    not bool(strict_b.get("rejected")),
                    recipient_verified=bool(strict_b.get("rejected")),
                    note=f"rejected={strict_b.get('rejected')} err={str(strict_b.get('error'))[:120]}",
                )
            else:
                obs("connected_app.browser.reject_unverified", 0, "-", True, recipient_verified=False, note="no live event found")

        # =====================================================================
        # SUITE C: CONNECTED-APP MODE — 1:1 AND GROUPS
        # =====================================================================
        app_owner_cfg = cfg.get("app_owner")
        if (not browser_mode) and app_owner_cfg and app_owner_cfg.get("private_keys_b64"):
            app_owner_id = str(app_owner_cfg["user_id"])
            app_owner_ver = str(app_owner_cfg["key_version"])
            app_created = worker.call(
                "create_chat",
                user_id=app_owner_id,
                key_version=app_owner_ver,
                private_keys_b64=app_owner_cfg["private_keys_b64"],
                client_app_id=client_app_id,
                reject_unverified=True,
            )
            app_cid = app_created["chat_id"]
            app_entry = {
                "client_app_id": client_app_id,
                "owner_id": app_owner_id,
                "public_key": app_owner_cfg["public_key"],
                "public_key_version": app_owner_ver,
                "signing_public_key": app_owner_cfg["signing_public_key"],
                "identity_public_key_signature": app_owner_cfg["identity_public_key_signature"],
            }
        else:
            app_owner_id = "990000000000000001"
            app_owner_ver = "1796800000001"
            app_created = worker.call(
                "create_chat",
                user_id=app_owner_id,
                key_version=app_owner_ver,
                private_keys_b64=None,
                client_app_id=client_app_id,
                reject_unverified=True,
            )
            app_cid = app_created["chat_id"]
            gen_pk = app_created["generated_public_key"]
            app_entry = {
                "client_app_id": client_app_id,
                "owner_id": app_owner_id,
                "public_key": gen_pk["public_key"],
                "public_key_version": app_owner_ver,
                "signing_public_key": gen_pk["signing_public_key"],
                "identity_public_key_signature": gen_pk["identity_public_key_signature"],
            }
        chat_ids.append(app_cid)

        aug_pks: dict[str, list[dict[str, Any]]] = {}
        for uid, recs in pks_by_user.items():
            new_recs = []
            for r in recs:
                copy_r = dict(r)
                existing = list(copy_r.get("connected_apps") or [])
                if not any(str(a.get("client_app_id")) == client_app_id for a in existing):
                    existing.append(app_entry)
                copy_r["connected_apps"] = existing
                new_recs.append(copy_r)
            aug_pks[uid] = new_recs
        worker.call("add_public_keys", chat_id=app_cid, public_keys=aug_pks)

        # C1. Connected-app 1:1 actions
        c_1on1_steps = [
            ("connected_app.1on1.mute", "POST", f"/2/chat/conversations/{dm_pe}/mute", worker.call("prepare_conversation_mute", chat_id=app_cid, conversation_id=dm_pe_canon, muted=True, sender_id=peer_id)["request_body"]),
            ("connected_app.1on1.unmute", "POST", f"/2/chat/conversations/{dm_pe}/unmute", worker.call("prepare_conversation_mute", chat_id=app_cid, conversation_id=dm_pe_canon, muted=False, sender_id=peer_id)["request_body"]),
            ("connected_app.1on1.archive", "POST", f"/2/chat/conversations/{dm_pe}/archive", worker.call("prepare_conversation_archive", chat_id=app_cid, conversation_id=dm_pe_canon, archived=True, sender_id=peer_id)["request_body"]),
            ("connected_app.1on1.delete_conversation", "POST", f"/2/chat/conversations/{dm_pe}/delete", worker.call("prepare_conversation_delete", chat_id=app_cid, conversation_id=dm_pe_canon, sender_id=peer_id)["request_body"]),
            ("connected_app.1on1.message_ttl_set", "PUT", f"/2/chat/conversations/{dm_pe}/message_ttl", worker.call("prepare_message_ttl_change", chat_id=app_cid, conversation_id=dm_pe_canon, ttl_msec=86400000, sender_id=peer_id)["request_body"]),
            ("connected_app.1on1.message_ttl_remove", "POST", f"/2/chat/conversations/{dm_pe}/message_ttl/remove", worker.call("prepare_message_ttl_remove", chat_id=app_cid, conversation_id=dm_pe_canon, sender_id=peer_id)["request_body"]),
            ("connected_app.1on1.screen_capture", "PUT", f"/2/chat/conversations/{dm_pe}/screen_capture", worker.call("prepare_screen_capture", chat_id=app_cid, conversation_id=dm_pe_canon, change="DetectionEnabled", sender_id=peer_id)["request_body"]),
            ("connected_app.1on1.delete_for_self", "POST", f"/2/chat/conversations/{dm_pe}/messages/delete", worker.call("prepare_message_delete", chat_id=app_cid, conversation_id=dm_pe_canon, sequence_ids=[dm_pe_seq or "1"], delete_for_all=False, sender_id=peer_id)["request_body"]),
            ("connected_app.1on1.delete_for_all", "POST", f"/2/chat/conversations/{dm_pe}/messages/delete", worker.call("prepare_message_delete", chat_id=app_cid, conversation_id=dm_pe_canon, sequence_ids=[dm_pe_seq or "1"], delete_for_all=True, sender_id=peer_id)["request_body"]),
            ("connected_app.1on1.mark_read", "POST", f"/2/chat/conversations/{dm_pe}/read", worker.call("prepare_mark_conversation_read", chat_id=app_cid, conversation_id=dm_pe_canon, seen_until_sequence_id=dm_pe_seq or "1", sender_id=peer_id)["request_body"]),
            ("connected_app.1on1.ckce_rotate", "POST", f"/2/chat/conversations/{dm_pe}/keys", worker.call("prepare_conversation_key_change", chat_id=app_cid, conversation_id=dm_pe_canon, member_ids=[peer_id, enr_id], sender_id=peer_id)["request_body"]),
        ]
        for cid, meth, url, body in c_1on1_steps:
            rr = api.call(tok_peer, meth, url, body)
            obs(cid, rr["status"], rr["trace_id"], _has_api_errors(rr), note=_err_snippet(rr))

        self_conv = f"{peer_id}-{peer_id}"
        p_self = worker.call("prepare_conversation_archive", chat_id=app_cid, conversation_id=dm_pe_canon, archived=True, sender_id=peer_id)
        r_self = api.call(tok_peer, "POST", f"/2/chat/conversations/{self_conv}/archive", p_self["request_body"])
        obs("connected_app.1on1.self_dm_archive_rejected", r_self["status"], r_self["trace_id"], _has_api_errors(r_self), note=_err_snippet(r_self))

        # Run direct 1:1 delete_conversation on this binding's dedicated dm_pe conversation
        # after connected_app.1on1 finishes so parallel bindings never touch a shared second 1:1 edge.
        if peer_cid:
            p_d1del = worker.call("prepare_conversation_delete", chat_id=peer_cid, conversation_id=dm_pe_canon)
            r_d1del = api.call(tok_peer, "POST", f"/2/chat/conversations/{dm_pe}/delete", p_d1del["request_body"])
            obs("direct.1on1.delete_conversation", r_d1del["status"], r_d1del["trace_id"], _has_api_errors(r_d1del), note=_err_snippet(r_d1del))

        # C2. Connected-app group create (expected 400 rejection)
        r_ag_init = api.call(tok_peer, "POST", "/2/chat/conversations/group/initialize", {})
        app_gid = (r_ag_init.get("json") or {}).get("data", {}).get("conversation_id")
        if app_gid:
            p_agc = worker.call(
                "prepare_group_create",
                chat_id=app_cid,
                conversation_id=app_gid,
                member_ids=[peer_id, grp_id, enr_id],
                admin_ids=[peer_id],
                title=f"reg-app-{binding_name}-{run_id}",
                sender_id=peer_id,
            )
            r_agc = api.call(tok_peer, "POST", "/2/chat/conversations/group", p_agc["request_body"])
            if not _has_api_errors(r_agc):
                created_groups.append(app_gid)
            obs("connected_app.group.create", r_agc["status"], r_agc["trace_id"], _has_api_errors(r_agc), note=_err_snippet(r_agc))

        # C3. Connected-app group operations on direct_gid
        if direct_gid and direct_gkey_b64 and direct_gkey_ver:
            p_gsend = worker.call(
                "encrypt_message",
                chat_id=app_cid,
                conversation_id=direct_gid,
                text=f"reg-app-grp-{binding_name}-{run_id}",
                sender_id=peer_id,
                conversation_key_b64=direct_gkey_b64,
                conversation_key_version=direct_gkey_ver,
            )
            r_gsend = api.call(tok_peer, "POST", f"/2/chat/conversations/{direct_gid}/messages", p_gsend["request_body"])
            obs("connected_app.group.send_message", r_gsend["status"], r_gsend["trace_id"], _has_api_errors(r_gsend), note=_err_snippet(r_gsend))

            g_dself_seq: str | None = None
            g_dall_seq: str | None = None
            if peer_cid:
                dself_txt = f"reg-app-delself-{binding_name}-{run_id}"
                dall_txt = f"reg-app-delall-{binding_name}-{run_id}"
                api.call(tok_peer, "POST", f"/2/chat/conversations/{direct_gid}/messages", worker.call("encrypt_message", chat_id=peer_cid, conversation_id=direct_gid, text=dself_txt)["request_body"])
                api.call(tok_peer, "POST", f"/2/chat/conversations/{direct_gid}/messages", worker.call("encrypt_message", chat_id=peer_cid, conversation_id=direct_gid, text=dall_txt)["request_body"])
                _, _, g_dself_seq, _, _, _ = _wait_for_message(api, worker, tok_peer, peer_cid, direct_gid, dself_txt)
                _, _, g_dall_seq, _, _, _ = _wait_for_message(api, worker, tok_peer, peer_cid, direct_gid, dall_txt)
            elif cfg.get("shared_group"):
                g_dself_seq = cfg["shared_group"].get("g_dself_seq")
                g_dall_seq = cfg["shared_group"].get("g_dall_seq")

            inv_tok2 = secrets.token_urlsafe(8).replace("-", "c").replace("_", "d")[:10]
            app_grp_steps = [
                ("connected_app.group.edit_title", "PUT", f"/2/chat/conversations/{direct_gid}", worker.call("prepare_group_title_change", chat_id=app_cid, conversation_id=direct_gid, new_title=f"reg-app-title-{run_id}", sender_id=peer_id, conversation_key_b64=direct_gkey_b64, conversation_key_version=direct_gkey_ver)["request_body"]),
                ("connected_app.group.edit_description", "PUT", f"/2/chat/conversations/{direct_gid}", worker.call("prepare_group_description_change", chat_id=app_cid, conversation_id=direct_gid, new_description=f"reg-app-desc-{run_id}", sender_id=peer_id, conversation_key_b64=direct_gkey_b64, conversation_key_version=direct_gkey_ver)["request_body"]),
                ("connected_app.group.add_admins", "POST", f"/2/chat/conversations/{direct_gid}/admins", worker.call("prepare_group_admins_add", chat_id=app_cid, conversation_id=direct_gid, user_ids=[grp_id], sender_id=peer_id)["request_body"]),
                ("connected_app.group.remove_admins", "POST", f"/2/chat/conversations/{direct_gid}/admins/remove", worker.call("prepare_group_admins_remove", chat_id=app_cid, conversation_id=direct_gid, user_ids=[grp_id], sender_id=peer_id)["request_body"]),
                ("connected_app.group.invite_enable", "POST", f"/2/chat/conversations/{direct_gid}/invite", worker.call("prepare_group_invite_enable", chat_id=app_cid, conversation_id=direct_gid, invite_url=f"https://x.com/i/chat/group_join/{direct_gid}/{inv_tok2}", sender_id=peer_id)["request_body"]),
                ("connected_app.group.invite_disable", "POST", f"/2/chat/conversations/{direct_gid}/invite/disable", worker.call("prepare_group_invite_disable", chat_id=app_cid, conversation_id=direct_gid, sender_id=peer_id)["request_body"]),
                ("connected_app.group.mark_read", "POST", f"/2/chat/conversations/{direct_gid}/read", worker.call("prepare_mark_conversation_read", chat_id=app_cid, conversation_id=direct_gid, seen_until_sequence_id=g_dself_seq or "1", sender_id=peer_id)["request_body"]),
                ("connected_app.group.mute", "POST", f"/2/chat/conversations/{direct_gid}/mute", worker.call("prepare_conversation_mute", chat_id=app_cid, conversation_id=direct_gid, muted=True, sender_id=peer_id)["request_body"]),
                ("connected_app.group.unmute", "POST", f"/2/chat/conversations/{direct_gid}/unmute", worker.call("prepare_conversation_mute", chat_id=app_cid, conversation_id=direct_gid, muted=False, sender_id=peer_id)["request_body"]),
                ("connected_app.group.archive", "POST", f"/2/chat/conversations/{direct_gid}/archive", worker.call("prepare_conversation_archive", chat_id=app_cid, conversation_id=direct_gid, archived=True, sender_id=peer_id)["request_body"]),
                ("connected_app.group.unarchive", "POST", f"/2/chat/conversations/{direct_gid}/unarchive", worker.call("prepare_conversation_archive", chat_id=app_cid, conversation_id=direct_gid, archived=False, sender_id=peer_id)["request_body"]),
                ("connected_app.group.message_ttl_set", "PUT", f"/2/chat/conversations/{direct_gid}/message_ttl", worker.call("prepare_message_ttl_change", chat_id=app_cid, conversation_id=direct_gid, ttl_msec=86400000, sender_id=peer_id)["request_body"]),
                ("connected_app.group.message_ttl_remove", "POST", f"/2/chat/conversations/{direct_gid}/message_ttl/remove", worker.call("prepare_message_ttl_remove", chat_id=app_cid, conversation_id=direct_gid, sender_id=peer_id)["request_body"]),
                ("connected_app.group.delete_for_self", "POST", f"/2/chat/conversations/{direct_gid}/messages/delete", worker.call("prepare_message_delete", chat_id=app_cid, conversation_id=direct_gid, sequence_ids=[g_dself_seq or "1"], delete_for_all=False, sender_id=peer_id)["request_body"]),
            ]
            for cid, meth, url, body in app_grp_steps:
                rr = api.call(tok_peer, meth, url, body)
                obs(cid, rr["status"], rr["trace_id"], _has_api_errors(rr), note=_err_snippet(rr))

            p_arm = worker.call(
                "prepare_group_members_remove",
                chat_id=app_cid,
                conversation_id=direct_gid,
                user_ids=[enr_id],
                remaining_member_ids=[peer_id, grp_id],
                title=f"reg-app-title-{run_id}",
                sender_id=peer_id,
            )
            r_arm = api.call(tok_peer, "POST", f"/2/chat/conversations/{direct_gid}/members/remove", p_arm["request_body"])
            obs("connected_app.group.remove_members", r_arm["status"], r_arm["trace_id"], _has_api_errors(r_arm), note=_err_snippet(r_arm))

            p_aam = worker.call(
                "prepare_group_members_change",
                chat_id=app_cid,
                conversation_id=direct_gid,
                new_member_ids=[enr_id],
                current_member_ids=[peer_id, grp_id],
                current_admin_ids=[peer_id],
                current_pending_member_ids=[],
                current_title=f"reg-app-title-{run_id}",
                sender_id=peer_id,
            )
            r_aam = api.call(tok_peer, "POST", f"/2/chat/conversations/{direct_gid}/members", p_aam["request_body"])
            obs("connected_app.group.add_members", r_aam["status"], r_aam["trace_id"], _has_api_errors(r_aam), note=_err_snippet(r_aam))

            p_grot = worker.call(
                "prepare_conversation_key_change",
                chat_id=app_cid,
                conversation_id=direct_gid,
                member_ids=[peer_id, grp_id, enr_id],
                sender_id=peer_id,
            )
            r_grot = api.call(tok_peer, "POST", f"/2/chat/conversations/{direct_gid}/keys", p_grot["request_body"])
            obs("connected_app.group.key_rotation", r_grot["status"], r_grot["trace_id"], _has_api_errors(r_grot), note=_err_snippet(r_grot))

            p_glv = worker.call("prepare_group_leave", chat_id=app_cid, conversation_id=direct_gid, sender_id=enr_id)
            r_glv = api.call(tok_enr, "POST", f"/2/chat/conversations/{direct_gid}/members/remove", p_glv["request_body"])
            obs("connected_app.group.leave", r_glv["status"], r_glv["trace_id"], _has_api_errors(r_glv), note=_err_snippet(r_glv))

            p_gda = worker.call("prepare_message_delete", chat_id=app_cid, conversation_id=direct_gid, sequence_ids=[g_dall_seq or "1"], delete_for_all=True, sender_id=peer_id)
            r_gda = api.call(tok_peer, "POST", f"/2/chat/conversations/{direct_gid}/messages/delete", p_gda["request_body"])
            obs("connected_app.group.delete_for_all_rejected", r_gda["status"], r_gda["trace_id"], _has_api_errors(r_gda), note=_err_snippet(r_gda))

            r_gda_empty = api.call(
                tok_peer,
                "POST",
                f"/2/chat/conversations/{direct_gid}/messages/delete",
                {"sequence_ids": [g_dall_seq or "1"], "delete_message_action": "delete_for_all", "action_signatures": []},
            )
            obs("connected_app.group.delete_for_all_empty_sigs_rejected", r_gda_empty["status"], r_gda_empty["trace_id"], _has_api_errors(r_gda_empty), note=_err_snippet(r_gda_empty))

            p_gdel = worker.call("prepare_conversation_delete", chat_id=app_cid, conversation_id=direct_gid, sender_id=peer_id)
            r_gdel = api.call(tok_peer, "POST", f"/2/chat/conversations/{direct_gid}/delete", p_gdel["request_body"])
            obs("connected_app.group.delete_conversation", r_gdel["status"], r_gdel["trace_id"], _has_api_errors(r_gdel), note=_err_snippet(r_gdel))

        return {
            "binding": binding_name,
            "run_id": run_id,
            "observations": observations,
            "shared_features": r_feat,
            "shared_public_keys": {"resp": r_pks, "by_user": pks_by_user},
            "last_group": {
                "conversation_id": direct_gid,
                "conversation_key_b64": direct_gkey_b64,
                "conversation_key_version": direct_gkey_ver,
                "dm_pe_seq": dm_pe_seq,
            } if direct_gid and not browser_mode else None,
        }
    finally:
        # Deterministic idempotent teardown: restore 1:1 settings and delete temporary groups.
        try:
            if peer_cid:
                api.call(tok_peer, "POST", f"/2/chat/conversations/{dm_pe}/unarchive", worker.call("prepare_conversation_archive", chat_id=peer_cid, conversation_id=dm_pe_canon, archived=False)["request_body"])
                api.call(tok_peer, "POST", f"/2/chat/conversations/{dm_pe}/unmute", worker.call("prepare_conversation_mute", chat_id=peer_cid, conversation_id=dm_pe_canon, muted=False)["request_body"])
                api.call(tok_peer, "POST", f"/2/chat/conversations/{dm_pe}/message_ttl/remove", worker.call("prepare_message_ttl_remove", chat_id=peer_cid, conversation_id=dm_pe_canon)["request_body"])
                for gid in created_groups:
                    api.call(tok_peer, "POST", f"/2/chat/conversations/{gid}/delete", worker.call("prepare_conversation_delete", chat_id=peer_cid, conversation_id=gid)["request_body"])
        except Exception:
            pass
        for cid in chat_ids:
            try:
                worker.call("close_chat", chat_id=cid)
            except Exception:
                pass
        worker.close()


if __name__ == "__main__":
    cfg = json.load(sys.stdin)
    print(json.dumps(run_all(cfg)))
