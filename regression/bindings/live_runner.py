#!/usr/bin/env python3
"""Live X API E2E runner driving the real chat_xdk Python binding.

Reads its run configuration (API base, routing headers, tokens, user keys) from
stdin JSON (never printing secrets) and outputs a structured JSON list of
observed case results (HTTP status, trace_id, recipient verification outcome,
and details) for evaluation against the declarative expected-behavior table.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from chat_xdk import (
    Chat,
    ConversationArchiveParams,
    ConversationDeleteParams,
    ConversationKeyChangeParams,
    ConversationMuteParams,
    DecryptEventsParams,
    DecryptFileParams,
    EncryptEditParams,
    EncryptFileParams,
    EncryptMessageParams,
    EncryptReactionParams,
    EncryptReplyParams,
    GroupAdminsAddParams,
    GroupAdminsRemoveParams,
    GroupCreateParams,
    GroupDescriptionChangeParams,
    GroupInviteDisableParams,
    GroupInviteEnableParams,
    GroupLeaveParams,
    GroupMembersChangeParams,
    GroupMembersRemoveParams,
    GroupTitleChangeParams,
    ImportKeysParams,
    MarkConversationReadParams,
    MessageDeleteParams,
    MessageTtlChangeParams,
    MessageTtlRemoveParams,
    ScreenCaptureChange,
    ScreenCaptureParams,
    SetIdentityParams,
    encrypted_file_size,
)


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
    def __init__(self, api_base: str, extra_headers: dict[str, str], proxy: str) -> None:
        self.api_base = api_base.rstrip("/")
        self.extra_headers = dict(extra_headers)
        self.opener = _build_opener(proxy)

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
            trace_id = exc.headers.get("x-transaction-id") or exc.headers.get("x-b3-traceid") or "-"
            hdrs = {k.lower(): v for k, v in exc.headers.items()}
            txt = exc.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(txt) if txt.strip() else {}
            except json.JSONDecodeError:
                parsed = {"raw": txt[:300]}
            return {"status": exc.code, "ok": False, "trace_id": trace_id, "json": parsed, "headers": hdrs}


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
    j = resp.get("json") or {}
    return isinstance(j.get("errors"), list) and len(j["errors"]) > 0


def _fetch_public_keys(api: ApiClient, token: str, user_ids: list[str]) -> tuple[dict[str, Any], dict[str, list[dict[str, Any]]]]:
    resp = api.call(token, "GET", f"/2/users/public_keys?ids={','.join(user_ids)}")
    by_user: dict[str, list[dict[str, Any]]] = {}
    for row in (resp.get("json") or {}).get("data", []):
        uid = str(row.get("user_id") or "")
        if uid:
            by_user.setdefault(uid, []).append(row)
    return resp, by_user


def _make_direct_chat(
    user_id: str,
    key_version: str,
    private_keys_b64: str,
    pks_by_user: dict[str, list[dict[str, Any]]],
    api: ApiClient,
    token: str,
) -> Chat:
    chat = Chat()
    chat.import_keys(ImportKeysParams(base64.b64decode(private_keys_b64), signing_key_version=key_version))
    chat.set_identity(SetIdentityParams(user_id, key_version))
    chat.set_cache_keys(True)
    chat.set_reject_unverified(True)
    chat.add_public_keys(pks_by_user)
    chat.set_resolve_public_keys(lambda ids: _fetch_public_keys(api, token, list(ids))[1])
    chat.set_resolve_conversation_keys(
        lambda rest_id, versions: (
            api.call(
                token,
                "GET",
                f"/2/chat/conversations/{urllib.parse.quote(rest_id, safe='')}/keys"
                + (f"?key_versions={urllib.parse.quote(','.join(versions))}" if versions else ""),
            ).get("json")
            or {}
        ).get("data", [])
    )
    return chat


def _verify_recipient_keys(
    api: ApiClient,
    recipient_token: str,
    recipient_user_id: str,
    recipient_key_version: str,
    recipient_private_keys_b64: str,
    pks_by_user: dict[str, list[dict[str, Any]]],
    rest_conv_id: str,
    expected_key_version: str | None = None,
    tries: int = 6,
    delay_s: float = 0.6,
) -> tuple[dict[str, Any], bool, str]:
    """Cold-start a fresh direct-mode recipient Chat and strictly verify every CKCE returned by /keys."""
    last_kres: dict[str, Any] = {"status": 0, "trace_id": "-"}
    last_note = "GET /keys did not return expected key"

    for attempt in range(max(1, tries)):
        kres = api.call(recipient_token, "GET", f"/2/chat/conversations/{rest_conv_id}/keys")
        last_kres = kres
        if _has_api_errors(kres):
            last_note = f"GET /keys failed: {_err_snippet(kres)}"
            # Do not burn retries on a hard 4xx/Not Found when no expected version wait is needed.
            if kres["status"] in (400, 401, 403, 404) or attempt + 1 >= tries:
                return kres, False, last_note
            time.sleep(delay_s)
            continue

        raw_events = [row["encoded_event"] for row in (kres.get("json") or {}).get("data", []) if row.get("encoded_event")]
        if not raw_events:
            last_note = "GET /keys returned 0 key events"
            if attempt + 1 < tries:
                time.sleep(delay_s)
                continue
            return kres, False, last_note

        fresh = _make_direct_chat(
            recipient_user_id,
            recipient_key_version,
            recipient_private_keys_b64,
            pks_by_user,
            api,
            recipient_token,
        )
        dec = fresh.decrypt_events(DecryptEventsParams(raw_events))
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
                str(u.get("conversation_key_version", "")) == expected_key_version for u in undec_items if isinstance(u, dict)
            )
            if dropped_target:
                return kres, False, last_note
            if expected_key_version in keys_map:
                return kres, True, last_note
            if attempt + 1 < tries:
                time.sleep(delay_s)
                continue
            return kres, False, f"expected key version {expected_key_version} not observed | {last_note}"

        if len(keys_map) > 0 and not undec_items:
            return kres, True, last_note
        return kres, False, last_note

    return last_kres, False, last_note


def _wait_for_message(
    api: ApiClient,
    recipient_token: str,
    recipient_chat: Chat,
    rest_conv_id: str,
    expected_text: str,
    tries: int = 8,
    delay_s: float = 0.9,
) -> tuple[dict[str, Any], dict[str, Any] | None, str | None, str | None, str]:
    last_resp: dict[str, Any] = {"status": 0, "trace_id": "-"}
    last_note = "message not found"
    for _ in range(tries):
        kres = api.call(recipient_token, "GET", f"/2/chat/conversations/{rest_conv_id}/keys")
        eres = api.call(recipient_token, "GET", f"/2/chat/conversations/{rest_conv_id}/events?max_results=20")
        last_resp = eres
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
        dec = recipient_chat.decrypt_events(DecryptEventsParams(encoded))
        for item in dec.get("events", []):
            ev = item.get("event", {})
            if ev.get("type") != "Message":
                continue
            content = ev.get("content") or {}
            txt = content.get("text") or content.get("updated_text")
            if txt == expected_text:
                seq_id = str(ev.get("meta", {}).get("sequence_id") or ev.get("sequence_id") or "")
                raw_b64 = item.get("original_b64") or raw_by_id.get(seq_id)
                verified = bool(ev.get("verified"))
                return eres, ev, seq_id, raw_b64, f"seq={seq_id} verified={verified}"
        last_note = f"not found yet (events={len(dec.get('events', []))}, errors={len(dec.get('errors', {}))})"
        time.sleep(delay_s)
    return last_resp, None, None, None, last_note


def run_all(cfg: dict[str, Any]) -> dict[str, Any]:
    api = ApiClient(cfg["api_base"], cfg["headers"], cfg.get("proxy", ""))
    users = cfg["users"]  # peer, grp, enr with id, token, key_version, private_keys_b64
    client_app_id = str(cfg["client_app_id"])
    run_id = int(time.time())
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
                "case_id": case_id,
                "status": status,
                "trace_id": trace_id,
                "api_error": api_error,
                "recipient_verified": recipient_verified,
                "note": note,
            }
        )

    # 0. Pre-flight: /2/chat/features + batch /2/users/public_keys + optional connected_apps probe
    r_feat = api.call(None, "GET", "/2/chat/features")
    obs(
        "meta.features",
        r_feat["status"],
        r_feat["trace_id"],
        _has_api_errors(r_feat) or "features" not in (r_feat.get("json") or {}),
        note=json.dumps((r_feat.get("json") or {}).get("features", {})),
    )

    all_ids = [users["peer"]["id"], users["grp"]["id"], users["enr"]["id"]]
    r_pks, pks_by_user = _fetch_public_keys(api, users["peer"]["token"], all_ids)
    obs(
        "meta.batch_public_keys",
        r_pks["status"],
        r_pks["trace_id"],
        _has_api_errors(r_pks) or len(pks_by_user) < 3,
        note=f"users_resolved={len(pks_by_user)}",
    )
    if _has_api_errors(r_pks) or len(pks_by_user) < 3:
        return {"observations": observations}

    probe_uid = cfg.get("connected_apps_probe_user_id")
    if probe_uid:
        r_probe, probe_by_user = _fetch_public_keys(api, users["peer"]["token"], [str(probe_uid)])
        recs = probe_by_user.get(str(probe_uid), [])
        apps = [a for rec in recs for a in (rec.get("connected_apps") or [])]
        obs(
            "meta.connected_apps_probe",
            r_probe["status"],
            r_probe["trace_id"],
            _has_api_errors(r_probe) or len(apps) == 0,
            note=f"connected_apps={len(apps)}",
        )

    peer = _make_direct_chat(
        users["peer"]["id"],
        users["peer"]["key_version"],
        users["peer"]["private_keys_b64"],
        pks_by_user,
        api,
        users["peer"]["token"],
    )
    grp = _make_direct_chat(
        users["grp"]["id"],
        users["grp"]["key_version"],
        users["grp"]["private_keys_b64"],
        pks_by_user,
        api,
        users["grp"]["token"],
    )
    enr = _make_direct_chat(
        users["enr"]["id"],
        users["enr"]["key_version"],
        users["enr"]["private_keys_b64"],
        pks_by_user,
        api,
        users["enr"]["token"],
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
    dm_pe_seq: str | None = None
    dm_pe_raw: str | None = None

    try:
        # =====================================================================
        # SUITE A: DIRECT MODE — 1:1 (peer <-> enr)
        # =====================================================================
        # A1. CKCE rotate + recipient verification
        ck_prep = peer.prepare_conversation_key_change(
            ConversationKeyChangeParams(conversation_id=dm_pe_canon, member_ids=[peer_id, enr_id])
        )
        r_ck = api.call(tok_peer, "POST", f"/2/chat/conversations/{ck_prep['rest_conversation_id']}/keys", ck_prep["request_body"])
        k_resp, k_ok, k_note = _verify_recipient_keys(
            api, tok_enr, enr_id, users["enr"]["key_version"], users["enr"]["private_keys_b64"], pks_by_user, dm_pe,
            expected_key_version=ck_prep["conversation_key_version"],
        )
        obs(
            "direct.1on1.ckce_rotate",
            r_ck["status"],
            r_ck["trace_id"],
            _has_api_errors(r_ck),
            recipient_verified=k_ok,
            note=f"kv={ck_prep['conversation_key_version']} | recip({k_resp['trace_id']}): {k_note}",
        )

        # A2. Send text + UTF-16 entity + cold-start recipient decrypt & signature verify
        txt_1on1 = f"👋 reg-direct-1on1-{run_id} #xchat"
        from chat_xdk import utf8_byte_offset_to_utf16
        ht_start = utf8_byte_offset_to_utf16(txt_1on1, txt_1on1.index("#xchat"))
        p_msg = peer.encrypt_message(
            EncryptMessageParams(dm_pe_canon, txt_1on1, entities=[(ht_start, ht_start + 6, "hashtag")])
        )
        r_msg = api.call(tok_peer, "POST", f"/2/chat/conversations/{p_msg.rest_conversation_id}/messages", p_msg.request_body)
        ev_r, ev_obj, dm_pe_seq, dm_pe_raw, wnote = _wait_for_message(api, tok_enr, enr, dm_pe, txt_1on1)
        obs(
            "direct.1on1.send_text_utf16",
            r_msg["status"],
            r_msg["trace_id"],
            _has_api_errors(r_msg),
            recipient_verified=bool(ev_obj and ev_obj.get("verified")),
            note=f"recip({ev_r['trace_id']}): {wnote}",
        )

        # A3. Media upload -> send -> download -> recipient decrypt
        media_pt = bytes((i * 37 + 13) & 0xFF for i in range(1500))
        enc_size = encrypted_file_size(len(media_pt))
        r_init = api.call(
            tok_peer,
            "POST",
            "/2/chat/media/upload/initialize",
            {"conversation_id": dm_pe_canon, "total_bytes": int(enc_size)},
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
                m_txt = f"reg-direct-media-{run_id}"
                mp = peer.encrypt_message(
                    EncryptMessageParams(
                        dm_pe_canon,
                        m_txt,
                        attachments=[
                            {
                                "attachment_type": "media",
                                "media_hash_key": mhk,
                                "width": 64,
                                "height": 64,
                                "filesize_bytes": int(enc_size),
                                "filename": "reg.bin",
                                "media_type": 5,
                                "plaintext_sha256": base64.b64encode(hashlib.sha256(media_pt).digest()).decode("ascii"),
                            }
                        ],
                    )
                )
                enc_bytes = peer.encrypt_file(EncryptFileParams(media_pt, mp.event_b64, mhk))
                r_app = api.call(
                    tok_peer,
                    "POST",
                    f"/2/chat/media/upload/{sess_id}/append",
                    {
                        "conversation_id": dm_pe_canon,
                        "media_hash_key": mhk,
                        "segment_index": "0",
                        "media": base64.b64encode(enc_bytes).decode("ascii"),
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
                r_msend = api.call(tok_peer, "POST", f"/2/chat/conversations/{dm_pe}/messages", mp.request_body)
                media_status = r_msend["status"]
                media_trace = r_msend["trace_id"]
                if not _has_api_errors(r_app) and not _has_api_errors(r_fin) and not _has_api_errors(r_msend):
                    ev_m, ev_mobj, _, raw_m, _ = _wait_for_message(api, tok_enr, enr, dm_pe, m_txt)
                    r_dl = api.call(tok_enr, "GET", f"/2/chat/media/{dm_pe}/{mhk}", raw_binary=True)
                    if ev_mobj and raw_m and r_dl.get("ok"):
                        kr_m = api.call(tok_enr, "GET", f"/2/chat/conversations/{dm_pe}/keys")
                        kevs = [x["encoded_event"] for x in (kr_m.get("json") or {}).get("data", []) if x.get("encoded_event")]
                        meta_kevs = (ev_m.get("json") or {}).get("meta", {}).get("conversation_key_events", [])
                        kevs.extend(k for k in meta_kevs if k)
                        ckm = enr.decrypt_events(DecryptEventsParams(kevs))["conversation_keys"]["keys"]
                        try:
                            dec_m = enr.decrypt_file(DecryptFileParams(r_dl["bytes"], raw_m, ckm, mhk))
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
            rep_txt = f"reg-direct-reply-{run_id}"
            p_rep = enr.encrypt_reply(EncryptReplyParams(dm_pe_canon, rep_txt, reply_to_event=dm_pe_raw))
            r_rep = api.call(tok_enr, "POST", f"/2/chat/conversations/{dm_pe}/messages", p_rep.request_body)
            ev_rep, ev_repobj, _, _, rnote = _wait_for_message(api, tok_peer, peer, dm_pe, rep_txt)
            obs(
                "direct.1on1.send_reply",
                r_rep["status"],
                r_rep["trace_id"],
                _has_api_errors(r_rep),
                recipient_verified=bool(ev_repobj and ev_repobj.get("verified")),
                note=f"recip({ev_rep['trace_id']}): {rnote}",
            )

            # A5. Reaction add & remove
            p_radd = peer.encrypt_add_reaction(EncryptReactionParams(dm_pe_raw, "🔥"))
            r_radd = api.call(tok_peer, "POST", f"/2/chat/conversations/{dm_pe}/messages", p_radd.request_body)
            obs("direct.1on1.reaction_add", r_radd["status"], r_radd["trace_id"], _has_api_errors(r_radd), note=_err_snippet(r_radd))

            p_rrm = peer.encrypt_remove_reaction(EncryptReactionParams(dm_pe_raw, "🔥"))
            r_rrm = api.call(tok_peer, "POST", f"/2/chat/conversations/{dm_pe}/messages", p_rrm.request_body)
            obs("direct.1on1.reaction_remove", r_rrm["status"], r_rrm["trace_id"], _has_api_errors(r_rrm), note=_err_snippet(r_rrm))

            # A6. Edit message
            p_ed = peer.encrypt_edit(EncryptEditParams(dm_pe_raw, f"reg-direct-edited-{run_id}"))
            r_ed = api.call(tok_peer, "POST", f"/2/chat/conversations/{dm_pe}/messages", p_ed.request_body)
            obs("direct.1on1.edit_message", r_ed["status"], r_ed["trace_id"], _has_api_errors(r_ed), note=_err_snippet(r_ed))

        # A7. Delete for self & delete for all
        for del_case, del_all in (("direct.1on1.delete_for_self", False), ("direct.1on1.delete_for_all", True)):
            dtxt = f"reg-direct-del-{del_all}-{run_id}"
            pm = peer.encrypt_message(EncryptMessageParams(dm_pe_canon, dtxt))
            api.call(tok_peer, "POST", f"/2/chat/conversations/{dm_pe}/messages", pm.request_body)
            _, _, dseq, _, _ = _wait_for_message(api, tok_peer, peer, dm_pe, dtxt)
            if dseq:
                pd = peer.prepare_message_delete(MessageDeleteParams(dm_pe_canon, [dseq], del_all))
                rd = api.call(tok_peer, "POST", f"/2/chat/conversations/{dm_pe}/messages/delete", pd["request_body"])
                obs(del_case, rd["status"], rd["trace_id"], _has_api_errors(rd), note=f"seq={dseq} {_err_snippet(rd)}")
            else:
                obs(del_case, 0, "-", True, note="could not locate target msg seq")

        # A8. Every remaining direct 1:1 action (archive/unarchive, TTL set/remove, screen capture, mute/unmute, mark read/unread, typing, delete_conversation)
        direct_1on1_steps = [
            ("direct.1on1.archive", "POST", f"/2/chat/conversations/{dm_pe}/archive", peer.prepare_conversation_archive(ConversationArchiveParams(dm_pe_canon, True))["request_body"]),
            ("direct.1on1.unarchive", "POST", f"/2/chat/conversations/{dm_pe}/unarchive", peer.prepare_conversation_archive(ConversationArchiveParams(dm_pe_canon, False))["request_body"]),
            ("direct.1on1.message_ttl_set", "PUT", f"/2/chat/conversations/{dm_pe}/message_ttl", peer.prepare_message_ttl_change(MessageTtlChangeParams(dm_pe_canon, 86400000))["request_body"]),
            ("direct.1on1.message_ttl_remove", "POST", f"/2/chat/conversations/{dm_pe}/message_ttl/remove", peer.prepare_message_ttl_remove(MessageTtlRemoveParams(dm_pe_canon))["request_body"]),
            ("direct.1on1.screen_capture_detection_on", "PUT", f"/2/chat/conversations/{dm_pe}/screen_capture", peer.prepare_screen_capture(ScreenCaptureParams(dm_pe_canon, ScreenCaptureChange.DetectionEnabled))["request_body"]),
            ("direct.1on1.screen_capture_detection_off", "PUT", f"/2/chat/conversations/{dm_pe}/screen_capture", peer.prepare_screen_capture(ScreenCaptureParams(dm_pe_canon, ScreenCaptureChange.DetectionDisabled))["request_body"]),
            ("direct.1on1.screen_capture_blocking_on", "PUT", f"/2/chat/conversations/{dm_pe}/screen_capture", peer.prepare_screen_capture(ScreenCaptureParams(dm_pe_canon, ScreenCaptureChange.BlockingEnabled))["request_body"]),
            ("direct.1on1.screen_capture_blocking_off", "PUT", f"/2/chat/conversations/{dm_pe}/screen_capture", peer.prepare_screen_capture(ScreenCaptureParams(dm_pe_canon, ScreenCaptureChange.BlockingDisabled))["request_body"]),
            ("direct.1on1.mute", "POST", f"/2/chat/conversations/{dm_pe}/mute", peer.prepare_conversation_mute(ConversationMuteParams(dm_pe_canon, True))["request_body"]),
            ("direct.1on1.unmute", "POST", f"/2/chat/conversations/{dm_pe}/unmute", peer.prepare_conversation_mute(ConversationMuteParams(dm_pe_canon, False))["request_body"]),
            ("direct.1on1.mark_read", "POST", f"/2/chat/conversations/{dm_pe}/read", peer.prepare_mark_conversation_read(MarkConversationReadParams(dm_pe_canon, dm_pe_seq or "1"))["request_body"]),
            ("direct.1on1.mark_unread", "POST", f"/2/chat/conversations/{dm_pe}/unread", {"seen_until_sequence_id": dm_pe_seq or "1"}),
            ("direct.1on1.typing", "POST", f"/2/chat/conversations/{dm_pe}/typing", {}),
            ("direct.1on1.delete_conversation", "POST", f"/2/chat/conversations/{dm_pg}/delete", peer.prepare_conversation_delete(ConversationDeleteParams(dm_pg_canon))["request_body"]),
        ]
        for cid, meth, url, body in direct_1on1_steps:
            rr = api.call(tok_peer, meth, url, body)
            obs(cid, rr["status"], rr["trace_id"], _has_api_errors(rr), note=_err_snippet(rr))

        # =====================================================================
        # SUITE B: DIRECT MODE — GROUPS (peer, grp, enr)
        # =====================================================================
        r_ginit = api.call(tok_peer, "POST", "/2/chat/conversations/group/initialize", {})
        direct_gid = (r_ginit.get("json") or {}).get("data", {}).get("conversation_id")
        obs("direct.group.initialize", r_ginit["status"], r_ginit["trace_id"], _has_api_errors(r_ginit) or not direct_gid, note=str(direct_gid))

        direct_gkey: bytes | None = None
        direct_gkey_ver: str | None = None
        if direct_gid:
            created_groups.append(direct_gid)
            pgc = peer.prepare_group_create(
                GroupCreateParams(
                    conversation_id=direct_gid,
                    member_ids=[peer_id, grp_id, enr_id],
                    admin_ids=[peer_id],
                    title=f"reg-direct-grp-{run_id}",
                )
            )
            direct_gkey = pgc["conversation_key"]
            direct_gkey_ver = pgc["conversation_key_version"]
            r_gc = api.call(tok_peer, "POST", "/2/chat/conversations/group", pgc["request_body"])
            gk_r, gk_ok, gk_note = _verify_recipient_keys(
                api, tok_grp, grp_id, users["grp"]["key_version"], users["grp"]["private_keys_b64"], pks_by_user, direct_gid,
                expected_key_version=direct_gkey_ver,
            )
            obs(
                "direct.group.create",
                r_gc["status"],
                r_gc["trace_id"],
                _has_api_errors(r_gc),
                recipient_verified=gk_ok,
                note=f"id={direct_gid} | recip({gk_r['trace_id']}): {gk_note}",
            )

            # Group direct send + recipient decrypt & sig verify
            gtxt = f"reg-direct-grp-msg-{run_id}"
            pgm = peer.encrypt_message(EncryptMessageParams(direct_gid, gtxt))
            r_gm = api.call(tok_peer, "POST", f"/2/chat/conversations/{direct_gid}/messages", pgm.request_body)
            ev_g, ev_gobj, g_seq, _, gnote = _wait_for_message(api, tok_grp, grp, direct_gid, gtxt)
            obs(
                "direct.group.send_message",
                r_gm["status"],
                r_gm["trace_id"],
                _has_api_errors(r_gm),
                recipient_verified=bool(ev_gobj and ev_gobj.get("verified")),
                note=f"recip({ev_g['trace_id']}): {gnote}",
            )

            # Direct group actions: title, description, admins add/remove, invite enable/disable, delete_for_all
            inv_tok = secrets.token_urlsafe(8).replace("-", "a").replace("_", "b")[:10]
            direct_grp_steps = [
                ("direct.group.edit_title", "PUT", f"/2/chat/conversations/{direct_gid}", peer.prepare_group_title_change(GroupTitleChangeParams(direct_gid, f"reg-title-{run_id}"))["request_body"]),
                ("direct.group.edit_description", "PUT", f"/2/chat/conversations/{direct_gid}", peer.prepare_group_description_change(GroupDescriptionChangeParams(direct_gid, f"reg-desc-{run_id}"))["request_body"]),
                ("direct.group.add_admins", "POST", f"/2/chat/conversations/{direct_gid}/admins", peer.prepare_group_admins_add(GroupAdminsAddParams(direct_gid, [grp_id]))["request_body"]),
                ("direct.group.remove_admins", "POST", f"/2/chat/conversations/{direct_gid}/admins/remove", peer.prepare_group_admins_remove(GroupAdminsRemoveParams(direct_gid, [grp_id]))["request_body"]),
                ("direct.group.invite_enable", "POST", f"/2/chat/conversations/{direct_gid}/invite", peer.prepare_group_invite_enable(GroupInviteEnableParams(direct_gid, f"https://x.com/i/chat/group_join/{direct_gid}/{inv_tok}"))["request_body"]),
                ("direct.group.invite_disable", "POST", f"/2/chat/conversations/{direct_gid}/invite/disable", peer.prepare_group_invite_disable(GroupInviteDisableParams(direct_gid))["request_body"]),
            ]
            for cid, meth, url, body in direct_grp_steps:
                rr = api.call(tok_peer, meth, url, body)
                obs(cid, rr["status"], rr["trace_id"], _has_api_errors(rr), note=_err_snippet(rr))

            if g_seq:
                pgd = peer.prepare_message_delete(MessageDeleteParams(direct_gid, [g_seq], True))
                r_gd = api.call(tok_peer, "POST", f"/2/chat/conversations/{direct_gid}/messages/delete", pgd["request_body"])
                obs("direct.group.delete_for_all", r_gd["status"], r_gd["trace_id"], _has_api_errors(r_gd), note=_err_snippet(r_gd))

            # Direct group remove_members + recipient verify rotated key
            prm = peer.prepare_group_members_remove(
                GroupMembersRemoveParams(
                    conversation_id=direct_gid,
                    user_ids=[enr_id],
                    remaining_member_ids=[peer_id, grp_id],
                    title=f"reg-title-{run_id}",
                )
            )
            direct_gkey = prm["conversation_key"]
            direct_gkey_ver = prm["conversation_key_version"]
            r_rm = api.call(tok_peer, "POST", f"/2/chat/conversations/{direct_gid}/members/remove", prm["request_body"])
            rk_r, rk_ok, rk_note = _verify_recipient_keys(
                api, tok_grp, grp_id, users["grp"]["key_version"], users["grp"]["private_keys_b64"], pks_by_user, direct_gid,
                expected_key_version=direct_gkey_ver,
            )
            obs(
                "direct.group.remove_members",
                r_rm["status"],
                r_rm["trace_id"],
                _has_api_errors(r_rm),
                recipient_verified=rk_ok,
                note=f"kv={direct_gkey_ver} | recip({rk_r['trace_id']}): {rk_note}",
            )

            # Direct group add_members + recipient verify rotated key
            pam = peer.prepare_group_members_change(
                GroupMembersChangeParams(
                    conversation_id=direct_gid,
                    new_member_ids=[enr_id],
                    current_member_ids=[peer_id, grp_id],
                    current_admin_ids=[peer_id],
                    current_pending_member_ids=[],
                    current_title=f"reg-title-{run_id}",
                )
            )
            direct_gkey = pam["conversation_key"]
            direct_gkey_ver = pam["conversation_key_version"]
            r_am = api.call(tok_peer, "POST", f"/2/chat/conversations/{direct_gid}/members", pam["request_body"])
            ak_r, ak_ok, ak_note = _verify_recipient_keys(
                api, tok_enr, enr_id, users["enr"]["key_version"], users["enr"]["private_keys_b64"], pks_by_user, direct_gid,
                expected_key_version=direct_gkey_ver,
            )
            obs(
                "direct.group.add_members",
                r_am["status"],
                r_am["trace_id"],
                _has_api_errors(r_am),
                recipient_verified=ak_ok,
                note=f"kv={direct_gkey_ver} | recip({ak_r['trace_id']}): {ak_note}",
            )

        # =====================================================================
        # SUITE C: CONNECTED-APP MODE — 1:1 AND GROUPS
        # =====================================================================
        app_chat = Chat()
        app_chat.set_cache_keys(True)
        app_owner_cfg = cfg.get("app_owner")
        if app_owner_cfg and app_owner_cfg.get("private_keys_b64"):
            app_owner_id = str(app_owner_cfg["user_id"])
            app_owner_ver = str(app_owner_cfg["key_version"])
            app_chat.import_keys(
                ImportKeysParams(base64.b64decode(app_owner_cfg["private_keys_b64"]), signing_key_version=app_owner_ver)
            )
            app_pks = app_chat.get_public_keys()
            app_entry = {
                "client_app_id": client_app_id,
                "owner_id": app_owner_id,
                "public_key": app_owner_cfg.get("public_key", app_pks.identity),
                "public_key_version": app_owner_ver,
                "signing_public_key": app_owner_cfg.get("signing_public_key", app_pks.signing),
                "identity_public_key_signature": app_owner_cfg["identity_public_key_signature"],
            }
        else:
            app_owner_id = "990000000000000001"
            app_owner_ver = "1796800000001"
            app_reg = app_chat.generate_keypairs().public_key
            app_entry = {
                "client_app_id": client_app_id,
                "owner_id": app_owner_id,
                "public_key": app_reg.public_key,
                "public_key_version": app_owner_ver,
                "signing_public_key": app_reg.signing_public_key,
                "identity_public_key_signature": app_reg.identity_public_key_signature,
            }

        app_chat.set_identity(SetIdentityParams(app_owner_id, app_owner_ver, client_app_id=client_app_id))

        def _augment(pk_map: dict[str, list[dict[str, Any]]]) -> dict[str, list[dict[str, Any]]]:
            out: dict[str, list[dict[str, Any]]] = {}
            for uid, recs in pk_map.items():
                new_recs = []
                for r in recs:
                    copy_r = dict(r)
                    existing = list(copy_r.get("connected_apps") or [])
                    if not any(str(a.get("client_app_id")) == client_app_id for a in existing):
                        existing.append(app_entry)
                    copy_r["connected_apps"] = existing
                    new_recs.append(copy_r)
                out[uid] = new_recs
            return out

        app_chat.add_public_keys(_augment(pks_by_user))
        app_chat.set_resolve_public_keys(lambda ids: _augment(_fetch_public_keys(api, tok_peer, list(ids))[1]))

        # C1. Connected-app 1:1 actions
        c_1on1_steps = [
            ("connected_app.1on1.mute", "POST", f"/2/chat/conversations/{dm_pe}/mute", app_chat.prepare_conversation_mute(ConversationMuteParams(dm_pe_canon, True, sender_id=peer_id))["request_body"]),
            ("connected_app.1on1.unmute", "POST", f"/2/chat/conversations/{dm_pe}/unmute", app_chat.prepare_conversation_mute(ConversationMuteParams(dm_pe_canon, False, sender_id=peer_id))["request_body"]),
            ("connected_app.1on1.archive", "POST", f"/2/chat/conversations/{dm_pe}/archive", app_chat.prepare_conversation_archive(ConversationArchiveParams(dm_pe_canon, True, sender_id=peer_id))["request_body"]),
            ("connected_app.1on1.delete_conversation", "POST", f"/2/chat/conversations/{dm_pe}/delete", app_chat.prepare_conversation_delete(ConversationDeleteParams(dm_pe_canon, sender_id=peer_id))["request_body"]),
            ("connected_app.1on1.message_ttl_set", "PUT", f"/2/chat/conversations/{dm_pe}/message_ttl", app_chat.prepare_message_ttl_change(MessageTtlChangeParams(dm_pe_canon, 86400000, sender_id=peer_id))["request_body"]),
            ("connected_app.1on1.message_ttl_remove", "POST", f"/2/chat/conversations/{dm_pe}/message_ttl/remove", app_chat.prepare_message_ttl_remove(MessageTtlRemoveParams(dm_pe_canon, sender_id=peer_id))["request_body"]),
            ("connected_app.1on1.screen_capture", "PUT", f"/2/chat/conversations/{dm_pe}/screen_capture", app_chat.prepare_screen_capture(ScreenCaptureParams(dm_pe_canon, ScreenCaptureChange.DetectionEnabled, sender_id=peer_id))["request_body"]),
            ("connected_app.1on1.delete_for_self", "POST", f"/2/chat/conversations/{dm_pe}/messages/delete", app_chat.prepare_message_delete(MessageDeleteParams(dm_pe_canon, [dm_pe_seq or "1"], False, sender_id=peer_id))["request_body"]),
            ("connected_app.1on1.delete_for_all", "POST", f"/2/chat/conversations/{dm_pe}/messages/delete", app_chat.prepare_message_delete(MessageDeleteParams(dm_pe_canon, [dm_pe_seq or "1"], True, sender_id=peer_id))["request_body"]),
            ("connected_app.1on1.mark_read", "POST", f"/2/chat/conversations/{dm_pe}/read", app_chat.prepare_mark_conversation_read(MarkConversationReadParams(dm_pe_canon, dm_pe_seq or "1", sender_id=peer_id))["request_body"]),
            ("connected_app.1on1.ckce_rotate", "POST", f"/2/chat/conversations/{dm_pe}/keys", app_chat.prepare_conversation_key_change(ConversationKeyChangeParams(conversation_id=dm_pe_canon, member_ids=[peer_id, enr_id], sender_id=peer_id))["request_body"]),
        ]
        for cid, meth, url, body in c_1on1_steps:
            rr = api.call(tok_peer, meth, url, body)
            obs(cid, rr["status"], rr["trace_id"], _has_api_errors(rr), note=_err_snippet(rr))

        # Deliberate negative case: self-DM with third_party_app_signature MUST return 400
        self_conv = f"{peer_id}-{peer_id}"
        p_self = app_chat.prepare_conversation_archive(ConversationArchiveParams(dm_pe_canon, True, sender_id=peer_id))
        r_self = api.call(tok_peer, "POST", f"/2/chat/conversations/{self_conv}/archive", p_self["request_body"])
        obs("connected_app.1on1.self_dm_archive_rejected", r_self["status"], r_self["trace_id"], _has_api_errors(r_self), note=_err_snippet(r_self))

        # C2. Connected-app group create (expected 400 rejection; verify no unsigned group CKCE slips through)
        r_ag_init = api.call(tok_peer, "POST", "/2/chat/conversations/group/initialize", {})
        app_gid = (r_ag_init.get("json") or {}).get("data", {}).get("conversation_id")
        if app_gid:
            p_agc = app_chat.prepare_group_create(
                GroupCreateParams(
                    conversation_id=app_gid,
                    member_ids=[peer_id, grp_id, enr_id],
                    admin_ids=[peer_id],
                    sender_id=peer_id,
                    title=f"reg-app-grp-{run_id}",
                )
            )
            r_agc = api.call(tok_peer, "POST", "/2/chat/conversations/group", p_agc["request_body"])
            if not _has_api_errors(r_agc):
                created_groups.append(app_gid)
                agk_r, agk_ok, agk_note = _verify_recipient_keys(
                    api, tok_peer, peer_id, users["peer"]["key_version"], users["peer"]["private_keys_b64"], pks_by_user, app_gid,
                    expected_key_version=p_agc["conversation_key_version"],
                )
                obs(
                    "connected_app.group.create",
                    r_agc["status"],
                    r_agc["trace_id"],
                    False,
                    recipient_verified=agk_ok,
                    note=f"id={app_gid} | recip({agk_r['trace_id']}): {agk_note}",
                )
            else:
                obs(
                    "connected_app.group.create",
                    r_agc["status"],
                    r_agc["trace_id"],
                    True,
                    note=_err_snippet(r_agc),
                )

        # C3. Connected-app group operations on direct_gid (which has a valid direct-mode signed key)
        if direct_gid and direct_gkey and direct_gkey_ver:
            # Connected-app group send message
            p_gsend = app_chat.encrypt_message(
                EncryptMessageParams(
                    direct_gid,
                    f"reg-app-grp-send-{run_id}",
                    sender_id=peer_id,
                    conversation_key=direct_gkey,
                    conversation_key_version=direct_gkey_ver,
                )
            )
            r_gsend = api.call(tok_peer, "POST", f"/2/chat/conversations/{direct_gid}/messages", p_gsend.request_body)
            obs("connected_app.group.send_message", r_gsend["status"], r_gsend["trace_id"], _has_api_errors(r_gsend), note=_err_snippet(r_gsend))

            # Seed two direct messages for connected-app group delete_for_self and expected-400 delete_for_all
            dself_txt = f"reg-app-grp-delself-{run_id}"
            dall_txt = f"reg-app-grp-delall-{run_id}"
            api.call(tok_peer, "POST", f"/2/chat/conversations/{direct_gid}/messages", peer.encrypt_message(EncryptMessageParams(direct_gid, dself_txt)).request_body)
            api.call(tok_peer, "POST", f"/2/chat/conversations/{direct_gid}/messages", peer.encrypt_message(EncryptMessageParams(direct_gid, dall_txt)).request_body)
            _, _, g_dself_seq, _, _ = _wait_for_message(api, tok_peer, peer, direct_gid, dself_txt)
            _, _, g_dall_seq, _, _ = _wait_for_message(api, tok_peer, peer, direct_gid, dall_txt)

            inv_tok2 = secrets.token_urlsafe(8).replace("-", "c").replace("_", "d")[:10]
            app_grp_steps = [
                ("connected_app.group.edit_title", "PUT", f"/2/chat/conversations/{direct_gid}", app_chat.prepare_group_title_change(GroupTitleChangeParams(direct_gid, f"reg-app-title-{run_id}", sender_id=peer_id, conversation_key=direct_gkey, conversation_key_version=direct_gkey_ver))["request_body"]),
                ("connected_app.group.edit_description", "PUT", f"/2/chat/conversations/{direct_gid}", app_chat.prepare_group_description_change(GroupDescriptionChangeParams(direct_gid, f"reg-app-desc-{run_id}", sender_id=peer_id, conversation_key=direct_gkey, conversation_key_version=direct_gkey_ver))["request_body"]),
                ("connected_app.group.add_admins", "POST", f"/2/chat/conversations/{direct_gid}/admins", app_chat.prepare_group_admins_add(GroupAdminsAddParams(direct_gid, [grp_id], sender_id=peer_id))["request_body"]),
                ("connected_app.group.remove_admins", "POST", f"/2/chat/conversations/{direct_gid}/admins/remove", app_chat.prepare_group_admins_remove(GroupAdminsRemoveParams(direct_gid, [grp_id], sender_id=peer_id))["request_body"]),
                ("connected_app.group.invite_enable", "POST", f"/2/chat/conversations/{direct_gid}/invite", app_chat.prepare_group_invite_enable(GroupInviteEnableParams(direct_gid, f"https://x.com/i/chat/group_join/{direct_gid}/{inv_tok2}", sender_id=peer_id))["request_body"]),
                ("connected_app.group.invite_disable", "POST", f"/2/chat/conversations/{direct_gid}/invite/disable", app_chat.prepare_group_invite_disable(GroupInviteDisableParams(direct_gid, sender_id=peer_id))["request_body"]),
                ("connected_app.group.mark_read", "POST", f"/2/chat/conversations/{direct_gid}/read", app_chat.prepare_mark_conversation_read(MarkConversationReadParams(direct_gid, g_dself_seq or "1", sender_id=peer_id))["request_body"]),
                ("connected_app.group.mute", "POST", f"/2/chat/conversations/{direct_gid}/mute", app_chat.prepare_conversation_mute(ConversationMuteParams(direct_gid, True, sender_id=peer_id))["request_body"]),
                ("connected_app.group.unmute", "POST", f"/2/chat/conversations/{direct_gid}/unmute", app_chat.prepare_conversation_mute(ConversationMuteParams(direct_gid, False, sender_id=peer_id))["request_body"]),
                ("connected_app.group.archive", "POST", f"/2/chat/conversations/{direct_gid}/archive", app_chat.prepare_conversation_archive(ConversationArchiveParams(direct_gid, True, sender_id=peer_id))["request_body"]),
                ("connected_app.group.unarchive", "POST", f"/2/chat/conversations/{direct_gid}/unarchive", app_chat.prepare_conversation_archive(ConversationArchiveParams(direct_gid, False, sender_id=peer_id))["request_body"]),
                ("connected_app.group.message_ttl_set", "PUT", f"/2/chat/conversations/{direct_gid}/message_ttl", app_chat.prepare_message_ttl_change(MessageTtlChangeParams(direct_gid, 86400000, sender_id=peer_id))["request_body"]),
                ("connected_app.group.message_ttl_remove", "POST", f"/2/chat/conversations/{direct_gid}/message_ttl/remove", app_chat.prepare_message_ttl_remove(MessageTtlRemoveParams(direct_gid, sender_id=peer_id))["request_body"]),
                ("connected_app.group.delete_for_self", "POST", f"/2/chat/conversations/{direct_gid}/messages/delete", app_chat.prepare_message_delete(MessageDeleteParams(direct_gid, [g_dself_seq or "1"], False, sender_id=peer_id))["request_body"]),
            ]
            for cid, meth, url, body in app_grp_steps:
                rr = api.call(tok_peer, meth, url, body)
                obs(cid, rr["status"], rr["trace_id"], _has_api_errors(rr), note=_err_snippet(rr))

            # Connected-app group remove_members
            p_arm = app_chat.prepare_group_members_remove(
                GroupMembersRemoveParams(
                    conversation_id=direct_gid,
                    user_ids=[enr_id],
                    remaining_member_ids=[peer_id, grp_id],
                    title=f"reg-app-title-{run_id}",
                    sender_id=peer_id,
                )
            )
            r_arm = api.call(tok_peer, "POST", f"/2/chat/conversations/{direct_gid}/members/remove", p_arm["request_body"])
            if not _has_api_errors(r_arm):
                arm_r, arm_ok, arm_note = _verify_recipient_keys(
                    api, tok_grp, grp_id, users["grp"]["key_version"], users["grp"]["private_keys_b64"], pks_by_user, direct_gid,
                    expected_key_version=p_arm["conversation_key_version"],
                )
                obs("connected_app.group.remove_members", r_arm["status"], r_arm["trace_id"], False, recipient_verified=arm_ok, note=f"recip({arm_r['trace_id']}): {arm_note}")
            else:
                obs("connected_app.group.remove_members", r_arm["status"], r_arm["trace_id"], True, recipient_verified=False, note=_err_snippet(r_arm))
                # Remove enr via direct mode so we can genuinely test connected-app add_members!
                drm = peer.prepare_group_members_remove(
                    GroupMembersRemoveParams(
                        conversation_id=direct_gid,
                        user_ids=[enr_id],
                        remaining_member_ids=[peer_id, grp_id],
                        title=f"reg-app-title-{run_id}",
                    )
                )
                api.call(tok_peer, "POST", f"/2/chat/conversations/{direct_gid}/members/remove", drm["request_body"])

            # Connected-app group add_members (expected 400 rejection)
            p_aam = app_chat.prepare_group_members_change(
                GroupMembersChangeParams(
                    conversation_id=direct_gid,
                    new_member_ids=[enr_id],
                    current_member_ids=[peer_id, grp_id],
                    current_admin_ids=[peer_id],
                    current_pending_member_ids=[],
                    current_title=f"reg-app-title-{run_id}",
                    sender_id=peer_id,
                )
            )
            r_aam = api.call(tok_peer, "POST", f"/2/chat/conversations/{direct_gid}/members", p_aam["request_body"])
            if not _has_api_errors(r_aam):
                aam_r, aam_ok, aam_note = _verify_recipient_keys(
                    api, tok_enr, enr_id, users["enr"]["key_version"], users["enr"]["private_keys_b64"], pks_by_user, direct_gid,
                    expected_key_version=p_aam["conversation_key_version"],
                )
                obs(
                    "connected_app.group.add_members",
                    r_aam["status"],
                    r_aam["trace_id"],
                    False,
                    recipient_verified=aam_ok,
                    note=f"kv={p_aam['conversation_key_version']} | recip({aam_r['trace_id']}): {aam_note}",
                )
            else:
                obs(
                    "connected_app.group.add_members",
                    r_aam["status"],
                    r_aam["trace_id"],
                    True,
                    note=_err_snippet(r_aam),
                )
                # Re-add enr via direct mode so enr is a valid member before testing connected_app.group.leave.
                dam = peer.prepare_group_members_change(
                    GroupMembersChangeParams(
                        conversation_id=direct_gid,
                        new_member_ids=[enr_id],
                        current_member_ids=[peer_id, grp_id],
                        current_admin_ids=[peer_id],
                        current_pending_member_ids=[],
                        current_title=f"reg-app-title-{run_id}",
                    )
                )
                api.call(tok_peer, "POST", f"/2/chat/conversations/{direct_gid}/members", dam["request_body"])

            # Connected-app group key rotation
            p_grot = app_chat.prepare_conversation_key_change(
                ConversationKeyChangeParams(
                    conversation_id=direct_gid,
                    member_ids=[peer_id, grp_id, enr_id],
                    sender_id=peer_id,
                )
            )
            r_grot = api.call(tok_peer, "POST", f"/2/chat/conversations/{direct_gid}/keys", p_grot["request_body"])
            if not _has_api_errors(r_grot):
                grot_r, grot_ok, grot_note = _verify_recipient_keys(
                    api, tok_grp, grp_id, users["grp"]["key_version"], users["grp"]["private_keys_b64"], pks_by_user, direct_gid,
                    expected_key_version=p_grot["conversation_key_version"],
                )
                obs("connected_app.group.key_rotation", r_grot["status"], r_grot["trace_id"], False, recipient_verified=grot_ok, note=f"recip({grot_r['trace_id']}): {grot_note}")
            else:
                obs("connected_app.group.key_rotation", r_grot["status"], r_grot["trace_id"], True, recipient_verified=False, note=_err_snippet(r_grot))

            # Connected-app group leave (as enr)
            p_glv = app_chat.prepare_group_leave(GroupLeaveParams(direct_gid, sender_id=enr_id))
            r_glv = api.call(tok_enr, "POST", f"/2/chat/conversations/{direct_gid}/members/remove", p_glv["request_body"])
            obs("connected_app.group.leave", r_glv["status"], r_glv["trace_id"], _has_api_errors(r_glv), note=_err_snippet(r_glv))

            # Expected-400 negative group cases
            p_gda = app_chat.prepare_message_delete(MessageDeleteParams(direct_gid, [g_dall_seq or "1"], True, sender_id=peer_id))
            r_gda = api.call(tok_peer, "POST", f"/2/chat/conversations/{direct_gid}/messages/delete", p_gda["request_body"])
            obs("connected_app.group.delete_for_all_rejected", r_gda["status"], r_gda["trace_id"], _has_api_errors(r_gda), note=_err_snippet(r_gda))

            r_gda_empty = api.call(
                tok_peer,
                "POST",
                f"/2/chat/conversations/{direct_gid}/messages/delete",
                {"sequence_ids": [g_dall_seq or "1"], "delete_message_action": "delete_for_all", "action_signatures": []},
            )
            obs("connected_app.group.delete_for_all_empty_sigs_rejected", r_gda_empty["status"], r_gda_empty["trace_id"], _has_api_errors(r_gda_empty), note=_err_snippet(r_gda_empty))

            # Connected-app group delete_conversation
            p_gdel = app_chat.prepare_conversation_delete(ConversationDeleteParams(direct_gid, sender_id=peer_id))
            r_gdel = api.call(tok_peer, "POST", f"/2/chat/conversations/{direct_gid}/delete", p_gdel["request_body"])
            obs("connected_app.group.delete_conversation", r_gdel["status"], r_gdel["trace_id"], _has_api_errors(r_gdel), note=_err_snippet(r_gdel))
    finally:
        # Deterministic idempotent teardown: restore 1:1 settings and delete any temporary groups.
        try:
            api.call(tok_peer, "POST", f"/2/chat/conversations/{dm_pe}/unarchive", peer.prepare_conversation_archive(ConversationArchiveParams(dm_pe_canon, False))["request_body"])
            api.call(tok_peer, "POST", f"/2/chat/conversations/{dm_pe}/unmute", peer.prepare_conversation_mute(ConversationMuteParams(dm_pe_canon, False))["request_body"])
            api.call(tok_peer, "POST", f"/2/chat/conversations/{dm_pe}/message_ttl/remove", peer.prepare_message_ttl_remove(MessageTtlRemoveParams(dm_pe_canon))["request_body"])
        except Exception:
            pass
        for gid in created_groups:
            try:
                api.call(tok_peer, "POST", f"/2/chat/conversations/{gid}/delete", peer.prepare_conversation_delete(ConversationDeleteParams(gid))["request_body"])
            except Exception:
                pass

    return {"observations": observations}


if __name__ == "__main__":
    cfg = json.loads(sys.stdin.read())
    print(json.dumps(run_all(cfg)))
