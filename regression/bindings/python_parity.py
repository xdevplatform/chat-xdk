#!/usr/bin/env python3
"""Python binding parity & cross-binding interop driver.

Drives the real `chat_xdk` PyO3 extension in both direct mode and connected-app mode,
verifies error kinds, and produces/verifies the shared InteropBundle JSON format.
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys

from chat_xdk import (
    Chat,
    ConversationArchiveParams,
    ConversationDeleteParams,
    ConversationKeyChangeParams,
    ConversationMuteParams,
    DecryptEventParams,
    DecryptEventsParams,
    DecryptFileParams,
    DecryptFileWithKeyParams,
    EncryptEditParams,
    EncryptFileParams,
    EncryptFileWithKeyParams,
    EncryptForwardParams,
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
    InvalidInputError,
    MarkConversationReadParams,
    MessageDeleteParams,
    MessageTtlChangeParams,
    MessageTtlRemoveParams,
    ScreenCaptureChange,
    ScreenCaptureParams,
    SetIdentityParams,
    VerificationError,
    encrypted_file_size,
)

CLIENT_APP_ID = "900001"


def _thrift_string_field(field_id: int, value: str) -> bytes:
    raw = value.encode("utf-8")
    return b"\x0b" + field_id.to_bytes(2, "big") + len(raw).to_bytes(4, "big") + raw


def _thrift_struct_field(field_id: int, body: bytes) -> bytes:
    return b"\x0c" + field_id.to_bytes(2, "big") + body


def _deliver_send(event_b64: str, seq: str) -> str:
    return base64.b64encode(_thrift_string_field(1, seq) + base64.b64decode(event_b64)).decode("ascii")


def _encode_sig(sig: dict) -> bytes:
    out = b""
    if sig.get("signature"):
        out += _thrift_string_field(1, sig["signature"])
    if sig.get("public_key_version"):
        out += _thrift_string_field(2, sig["public_key_version"])
    if sig.get("signature_version"):
        out += _thrift_string_field(3, sig["signature_version"])
    app_sig = sig.get("third_party_app_signature")
    if app_sig:
        inner = b""
        if app_sig.get("client_application_id"):
            inner += _thrift_string_field(1, app_sig["client_application_id"])
        if app_sig.get("owner_user_id"):
            inner += _thrift_string_field(2, app_sig["owner_user_id"])
        inner += _thrift_string_field(3, app_sig["signature"])
        inner += _thrift_string_field(4, app_sig["public_key_version"])
        inner += _thrift_string_field(5, app_sig["signature_version"])
        inner += b"\x00"
        out += _thrift_struct_field(6, inner)
    return out + b"\x00"


def _deliver_action(action: dict, sender_id: str, conv_id: str, seq: str) -> str:
    delivered = (
        _thrift_string_field(1, seq)
        + _thrift_string_field(2, action["message_id"])
        + _thrift_string_field(3, sender_id)
        + _thrift_string_field(4, conv_id)
        + _thrift_string_field(6, "1700000000000")
        + _thrift_struct_field(7, base64.b64decode(action["encoded_message_event_detail"]))
        + _thrift_struct_field(9, _encode_sig(action["message_event_signature"]))
        + b"\x00"
    )
    return base64.b64encode(delivered).decode("ascii")


def write_bundle(out_path: str) -> None:
    alice = Chat()
    alice_reg = alice.generate_keypairs().public_key
    alice.set_identity(SetIdentityParams("1111", "1"))
    alice.set_cache_keys(True)

    bob = Chat()
    bob_reg = bob.generate_keypairs().public_key
    bob.set_identity(SetIdentityParams("2222", "1"))
    bob.set_cache_keys(True)

    app_owner = Chat()
    app_reg = app_owner.generate_keypairs().public_key
    app_owner.set_identity(SetIdentityParams("9999", "1", client_app_id=CLIENT_APP_ID))
    app_owner.set_cache_keys(True)

    app_entry = {
        "client_app_id": CLIENT_APP_ID,
        "owner_id": "9999",
        "public_key": app_reg.public_key,
        "public_key_version": "1",
        "signing_public_key": app_reg.signing_public_key,
        "identity_public_key_signature": app_reg.identity_public_key_signature,
    }
    alice_rec = {
        "public_key_version": "1",
        "public_key": alice_reg.public_key,
        "signing_public_key": alice_reg.signing_public_key,
        "identity_public_key_signature": alice_reg.identity_public_key_signature,
        "connected_apps": [app_entry],
    }
    bob_rec = {
        "public_key_version": "1",
        "public_key": bob_reg.public_key,
        "signing_public_key": bob_reg.signing_public_key,
        "identity_public_key_signature": bob_reg.identity_public_key_signature,
    }
    app_rec = {
        "public_key_version": "1",
        "public_key": app_reg.public_key,
        "signing_public_key": app_reg.signing_public_key,
        "identity_public_key_signature": app_reg.identity_public_key_signature,
    }
    roster = {"1111": [alice_rec], "2222": [bob_rec], "9999": [app_rec]}
    alice.add_public_keys(roster)
    bob.add_public_keys(roster)
    app_owner.add_public_keys(roster)

    ck = alice.prepare_conversation_key_change(
        ConversationKeyChangeParams(
            [
                {
                    "user_id": "1111",
                    "identity_public_key": alice_reg.public_key,
                    "public_key_version": "1",
                    "connected_apps": [app_entry],
                },
                {
                    "user_id": "2222",
                    "identity_public_key": bob_reg.public_key,
                    "public_key_version": "1",
                },
            ]
        )
    )
    ck_ver = ck["conversation_key_version"]
    ck_ev = _deliver_action(ck["action_signatures"][0], "1111", "1111:2222", "90010")
    app_init = app_owner.decrypt_events(DecryptEventsParams([ck_ev]))
    assert not app_init["errors"], f"app_init errors: {app_init['errors']}"
    assert ck_ver in app_init["conversation_keys"]["keys"]

    # Direct sends + 1:1 actions
    direct_text = "Direct hello from python-pyo3 café"
    m1 = alice.encrypt_message(
        EncryptMessageParams(
            "1111:2222",
            direct_text,
            ctas=[{"label": "Open", "url": "https://x.com"}],
            quick_reply={"request": {"options": {"id": "qr-py", "options": [{"id": "1", "label": "Yes"}]}}},
        )
    )
    m1_ev = _deliver_send(m1.event_b64, "90011")
    r1 = alice.encrypt_reply(EncryptReplyParams("1111:2222", "Python reply", reply_to_event=m1_ev))
    r1_ev = _deliver_send(r1.event_b64, "90012")
    rx1 = alice.encrypt_add_reaction(EncryptReactionParams(m1_ev, "🔥"))
    rx1_ev = _deliver_send(rx1.event_b64, "90013")
    ed1 = alice.encrypt_edit(EncryptEditParams(m1_ev, "Edited from python"))
    ed1_ev = _deliver_send(ed1.event_b64, "90014")
    fw1 = alice.encrypt_forward(EncryptForwardParams("1111:2222", "Forwarded from python"))
    fw1_ev = _deliver_send(fw1.event_b64, "90015")
    rd1 = alice.prepare_mark_conversation_read(
        MarkConversationReadParams("1111:2222", "90011", seen_at_msec=1700000001000)
    )
    rd1_ev = _deliver_action(rd1["action_signatures"][0], "1111", "1111:2222", "90016")
    ar1 = alice.prepare_conversation_archive(ConversationArchiveParams("1111:2222", True))
    ar1_ev = _deliver_action(ar1["action_signatures"][0], "1111", "1111:2222", "90017")
    mu1 = alice.prepare_conversation_mute(ConversationMuteParams("1111:2222", True))
    mu1_ev = _deliver_action(mu1["action_signatures"][0], "1111", "1111:1111", "90018")
    tt1 = alice.prepare_message_ttl_change(MessageTtlChangeParams("1111:2222", 60000))
    tt1_ev = _deliver_action(tt1["action_signatures"][0], "1111", "1111:2222", "90019")
    sc1 = alice.prepare_screen_capture(ScreenCaptureParams("1111:2222", ScreenCaptureChange.BlockingEnabled))
    sc1_ev = _deliver_action(sc1["action_signatures"][0], "1111", "1111:2222", "90020")
    dl1 = alice.prepare_message_delete(MessageDeleteParams("1111:2222", ["90011"], False))
    dl1_ev = _deliver_action(dl1["action_signatures"][0], "1111", "1111:2222", "90021")

    # Connected-app sends + read receipt
    app_text = "Connected-app hello from python-pyo3"
    am1 = app_owner.encrypt_message(EncryptMessageParams("1111:2222", app_text))
    am1_ev = _deliver_send(am1.event_b64, "90030")
    ar_app = app_owner.encrypt_reply(EncryptReplyParams("1111:2222", "Connected-app reply", reply_to_event=am1_ev))
    ar_app_ev = _deliver_send(ar_app.event_b64, "90031")
    ard = app_owner.prepare_mark_conversation_read(
        MarkConversationReadParams("1111:2222", "90030", seen_at_msec=1700000002000)
    )
    ard_ev = _deliver_action(ard["action_signatures"][0], "1111", "1111:2222", "90032")

    # Media
    media_pt = bytes((i * 19 + 3) & 0xFF for i in range(2048))
    mhk = "py-interop-media-1"
    mm = alice.encrypt_message(
        EncryptMessageParams(
            "1111:2222",
            "python media",
            attachments=[
                {
                    "attachment_type": "media",
                    "media_hash_key": mhk,
                    "width": 100,
                    "height": 100,
                    "filesize_bytes": encrypted_file_size(len(media_pt)),
                    "filename": "py.bin",
                    "media_type": 5,
                    "plaintext_sha256": base64.b64encode(hashlib.sha256(media_pt).digest()).decode("ascii"),
                }
            ],
        )
    )
    mm_ev = _deliver_send(mm.event_b64, "90040")
    media_enc = alice.encrypt_file(EncryptFileParams(media_pt, mm.event_b64, mhk))
    standalone_key = bytes([0x5A] * 32)
    standalone_enc = alice.encrypt_file_with_key(EncryptFileWithKeyParams(media_pt, standalone_key))

    # Group
    gid = "g77777"
    gc = alice.prepare_group_create(
        GroupCreateParams(
            [
                {"user_id": "1111", "identity_public_key": alice_reg.public_key, "public_key_version": "1"},
                {"user_id": "2222", "identity_public_key": bob_reg.public_key, "public_key_version": "1"},
            ],
            gid,
            ["1111", "2222"],
            ["1111"],
            title="Python Group",
        )
    )
    g_events = [_deliver_action(a, "1111", gid, str(91000 + i)) for i, a in enumerate(gc["action_signatures"])]
    g_text = "Group hello from python-pyo3"
    gm = alice.encrypt_message(EncryptMessageParams(gid, g_text))
    g_events.append(_deliver_send(gm.event_b64, "91010"))

    # Error-kind parity checks
    try:
        alice.set_identity(SetIdentityParams("not-numeric", "1"))
        raise AssertionError("expected InvalidInputError")
    except InvalidInputError:
        pass

    signed_payload = "chat-xdk-python-parity-payload-v1"
    sig = alice.sign(signed_payload.encode("utf-8"))

    # Extract Bob's encrypted copy of the conversation key from the CKCE for cross-checks
    bob_entry = next(k for k in ck["conversation_participant_keys"] if k["user_id"] == "2222")
    ecies_pt = bytes(bob.decrypt_conversation_key(bob_entry["encrypted_conversation_key"]))

    bundle = {
        "producer": "python-pyo3",
        "v1_send": True,
        "alice_id": "1111",
        "bob_id": "2222",
        "app_owner_id": "9999",
        "client_app_id": CLIENT_APP_ID,
        "key_version": "1",
        "alice_private_keys_b64": base64.b64encode(bytes(alice.export_keys())).decode("ascii"),
        "bob_private_keys_b64": base64.b64encode(bytes(bob.export_keys())).decode("ascii"),
        "app_owner_private_keys_b64": base64.b64encode(bytes(app_owner.export_keys())).decode("ascii"),
        "alice_public_key_record": alice_rec,
        "bob_public_key_record": bob_rec,
        "app_owner_public_key_record": app_rec,
        "conversation_id": "1111:2222",
        "conversation_key_version": ck_ver,
        "conversation_key_b64": base64.b64encode(ecies_pt).decode("ascii"),
        "ckce_event_b64": ck_ev,
        "direct_events": [m1_ev, r1_ev, rx1_ev, ed1_ev, fw1_ev, rd1_ev, ar1_ev, mu1_ev, tt1_ev, sc1_ev, dl1_ev],
        "direct_expected_text": direct_text,
        "connected_app_events": [am1_ev, ar_app_ev, ard_ev],
        "connected_app_expected_text": app_text,
        "media_event_b64": mm_ev,
        "media_hash_key": mhk,
        "media_plaintext_b64": base64.b64encode(media_pt).decode("ascii"),
        "media_encrypted_b64": base64.b64encode(media_enc).decode("ascii"),
        "standalone_key_b64": base64.b64encode(standalone_key).decode("ascii"),
        "standalone_encrypted_b64": base64.b64encode(standalone_enc).decode("ascii"),
        "group_id": gid,
        "group_events": g_events,
        "group_expected_text": g_text,
        "ecies_plaintext_b64": base64.b64encode(ecies_pt).decode("ascii"),
        "ecies_ciphertext_for_bob_b64": bob_entry["encrypted_conversation_key"],
        "secretbox_plaintext_b64": base64.b64encode(b"python-placeholder").decode("ascii"),
        "secretbox_ciphertext_b64": "",
        "signed_payload_utf8": signed_payload,
        "alice_signature_b64": base64.b64encode(sig).decode("ascii"),
    }
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(bundle, fh, indent=2)
    print(f"Python wrote parity bundle to {out_path}")


def verify_bundle(in_path: str) -> None:
    with open(in_path, "r", encoding="utf-8") as fh:
        b = json.load(fh)

    roster = {
        b["alice_id"]: [b["alice_public_key_record"]],
        b["bob_id"]: [b["bob_public_key_record"]],
        b["app_owner_id"]: [b["app_owner_public_key_record"]],
    }

    bob = Chat()
    bob.import_keys(ImportKeysParams(base64.b64decode(b["bob_private_keys_b64"]), signing_key_version=b["key_version"]))
    bob.set_identity(SetIdentityParams(b["bob_id"], b["key_version"]))
    bob.set_cache_keys(True)
    bob.add_public_keys(roster)

    events = [b["ckce_event_b64"], *b["direct_events"], *b["connected_app_events"], b["media_event_b64"]]
    res = bob.decrypt_events(DecryptEventsParams(events))
    assert not res["errors"], f"Python Bob failed decrypting {b['producer']}: {res['errors']}"

    keys_map = res["conversation_keys"]["keys"]
    assert keys_map[b["conversation_key_version"]] == base64.b64decode(b["conversation_key_b64"])

    texts = [
        e["event"]["content"].get("text")
        for e in res["events"]
        if e["event"].get("type") == "Message" and e["event"].get("verified")
    ]
    assert b["direct_expected_text"] in texts, f"Missing direct text in {texts}"
    assert b["connected_app_expected_text"] in texts, f"Missing connected-app text in {texts}"

    media_pt = base64.b64decode(b["media_plaintext_b64"])
    assert (
        bob.decrypt_file(
            DecryptFileParams(
                base64.b64decode(b["media_encrypted_b64"]),
                b["media_event_b64"],
                keys_map,
                b["media_hash_key"],
            )
        )
        == media_pt
    )
    assert (
        bob.decrypt_file_with_key(
            DecryptFileWithKeyParams(
                base64.b64decode(b["standalone_encrypted_b64"]),
                base64.b64decode(b["standalone_key_b64"]),
            )
        )
        == media_pt
    )

    gres = bob.decrypt_events(DecryptEventsParams(b["group_events"]))
    assert not gres["errors"], f"Python group errors: {gres['errors']}"
    gtexts = [e["event"]["content"].get("text") for e in gres["events"] if e["event"].get("type") == "Message"]
    assert b["group_expected_text"] in gtexts

    # Connected app unwraps CKCE via third_party_integration_keys
    app = Chat()
    app.import_keys(
        ImportKeysParams(base64.b64decode(b["app_owner_private_keys_b64"]), signing_key_version=b["key_version"])
    )
    app.set_identity(SetIdentityParams(b["app_owner_id"], b["key_version"], client_app_id=b["client_app_id"]))
    app.set_cache_keys(True)
    app.add_public_keys(roster)
    app_res = app.decrypt_events(DecryptEventsParams([b["ckce_event_b64"], b["direct_events"][0]]))
    assert not app_res["errors"], f"Python connected-app errors: {app_res['errors']}"

    # Strict verification: decrypt_event without signing keys must raise VerificationError
    fresh = Chat()
    try:
        fresh.decrypt_event(DecryptEventParams(b["direct_events"][0], keys_map))
        raise AssertionError("expected VerificationError without signing keys")
    except VerificationError:
        pass

    assert bob.verify(
        b["alice_public_key_record"]["signing_public_key"],
        base64.b64decode(b["alice_signature_b64"]),
        b["signed_payload_utf8"].encode("utf-8"),
    )
    print(f"Python verified bundle from '{b['producer']}' cleanly")


def _screen_capture_enum(name: str) -> ScreenCaptureChange:
    return {
        "DetectionEnabled": ScreenCaptureChange.DetectionEnabled,
        "DetectionDisabled": ScreenCaptureChange.DetectionDisabled,
        "BlockingEnabled": ScreenCaptureChange.BlockingEnabled,
        "BlockingDisabled": ScreenCaptureChange.BlockingDisabled,
    }[name]


def run_live_worker() -> None:
    chats: dict[str, Chat] = {}
    next_id = 1
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            op = req["op"]
            if op == "create_chat":
                cid = f"c{next_id}"
                next_id += 1
                chat = Chat()
                chat.set_reject_unverified(bool(req.get("reject_unverified", True)))
                chat.set_cache_keys(True)
                gen_pk = None
                if req.get("private_keys_b64"):
                    chat.import_keys(
                        ImportKeysParams(
                            base64.b64decode(req["private_keys_b64"]),
                            signing_key_version=str(req["key_version"]),
                        )
                    )
                else:
                    reg = chat.generate_keypairs().public_key
                    gen_pk = {
                        "public_key": reg.public_key,
                        "signing_public_key": reg.signing_public_key,
                        "identity_public_key_signature": reg.identity_public_key_signature,
                    }
                chat.set_identity(
                    SetIdentityParams(
                        str(req["user_id"]),
                        str(req["key_version"]),
                        client_app_id=req.get("client_app_id"),
                    )
                )
                if req.get("public_keys"):
                    chat.add_public_keys(req["public_keys"])
                chats[cid] = chat
                result: object = {"chat_id": cid, "generated_public_key": gen_pk}
            elif op == "close_chat":
                chats.pop(req["chat_id"], None)
                result = {}
            elif op == "add_public_keys":
                chats[req["chat_id"]].add_public_keys(req["public_keys"])
                result = {}
            elif op == "encrypted_file_size":
                result = {"encrypted_size": int(encrypted_file_size(int(req["plaintext_size"])))}
            elif op == "prepare_conversation_key_change":
                p = chats[req["chat_id"]].prepare_conversation_key_change(
                    ConversationKeyChangeParams(
                        conversation_id=req.get("conversation_id"),
                        member_ids=req.get("member_ids"),
                        sender_id=req.get("sender_id"),
                    )
                )
                result = {
                    "request_body": p["request_body"],
                    "conversation_key_b64": base64.b64encode(bytes(p["conversation_key"])).decode("ascii"),
                    "conversation_key_version": p["conversation_key_version"],
                }
            elif op == "encrypt_message":
                ck_b64 = req.get("conversation_key_b64")
                p = chats[req["chat_id"]].encrypt_message(
                    EncryptMessageParams(
                        req["conversation_id"],
                        req["text"],
                        sender_id=req.get("sender_id"),
                        attachments=req.get("attachments"),
                        conversation_key=base64.b64decode(ck_b64) if ck_b64 else None,
                        conversation_key_version=req.get("conversation_key_version"),
                    )
                )
                result = {"request_body": p.request_body, "event_b64": p.event_b64}
            elif op == "encrypt_file":
                enc = chats[req["chat_id"]].encrypt_file(
                    EncryptFileParams(base64.b64decode(req["plaintext_b64"]), req["event_b64"], req["media_hash_key"])
                )
                result = {"ciphertext_b64": base64.b64encode(bytes(enc)).decode("ascii")}
            elif op == "decrypt_file":
                ckm = {str(k): base64.b64decode(v) for k, v in (req.get("conversation_keys") or {}).items()}
                dec = chats[req["chat_id"]].decrypt_file(
                    DecryptFileParams(base64.b64decode(req["ciphertext_b64"]), req["event_b64"], ckm, req["media_hash_key"])
                )
                result = {"plaintext_b64": base64.b64encode(bytes(dec)).decode("ascii")}
            elif op == "encrypt_reply":
                p = chats[req["chat_id"]].encrypt_reply(
                    EncryptReplyParams(req["conversation_id"], req["text"], reply_to_event=req["reply_to_event"])
                )
                result = {"request_body": p.request_body}
            elif op == "encrypt_reaction":
                c = chats[req["chat_id"]]
                rp = EncryptReactionParams(req["target_event"], req["emoji"])
                p = c.encrypt_add_reaction(rp) if req.get("add") else c.encrypt_remove_reaction(rp)
                result = {"request_body": p.request_body}
            elif op == "encrypt_edit":
                p = chats[req["chat_id"]].encrypt_edit(EncryptEditParams(req["target_event"], req["text"]))
                result = {"request_body": p.request_body}
            elif op == "prepare_message_delete":
                p = chats[req["chat_id"]].prepare_message_delete(
                    MessageDeleteParams(req["conversation_id"], req["sequence_ids"], bool(req["delete_for_all"]), sender_id=req.get("sender_id"))
                )
                result = {"request_body": p["request_body"]}
            elif op == "prepare_conversation_archive":
                p = chats[req["chat_id"]].prepare_conversation_archive(
                    ConversationArchiveParams(req["conversation_id"], bool(req["archived"]), sender_id=req.get("sender_id"))
                )
                result = {"request_body": p["request_body"]}
            elif op == "prepare_message_ttl_change":
                p = chats[req["chat_id"]].prepare_message_ttl_change(
                    MessageTtlChangeParams(req["conversation_id"], int(req["ttl_msec"]), sender_id=req.get("sender_id"))
                )
                result = {"request_body": p["request_body"]}
            elif op == "prepare_message_ttl_remove":
                p = chats[req["chat_id"]].prepare_message_ttl_remove(
                    MessageTtlRemoveParams(req["conversation_id"], sender_id=req.get("sender_id"))
                )
                result = {"request_body": p["request_body"]}
            elif op == "prepare_screen_capture":
                p = chats[req["chat_id"]].prepare_screen_capture(
                    ScreenCaptureParams(req["conversation_id"], _screen_capture_enum(req["change"]), sender_id=req.get("sender_id"))
                )
                result = {"request_body": p["request_body"]}
            elif op == "prepare_conversation_mute":
                p = chats[req["chat_id"]].prepare_conversation_mute(
                    ConversationMuteParams(req["conversation_id"], bool(req["muted"]), sender_id=req.get("sender_id"))
                )
                result = {"request_body": p["request_body"]}
            elif op == "prepare_mark_conversation_read":
                p = chats[req["chat_id"]].prepare_mark_conversation_read(
                    MarkConversationReadParams(req["conversation_id"], req["seen_until_sequence_id"], sender_id=req.get("sender_id"))
                )
                result = {"request_body": p["request_body"]}
            elif op == "prepare_conversation_delete":
                p = chats[req["chat_id"]].prepare_conversation_delete(
                    ConversationDeleteParams(req["conversation_id"], sender_id=req.get("sender_id"))
                )
                result = {"request_body": p["request_body"]}
            elif op == "prepare_group_create":
                p = chats[req["chat_id"]].prepare_group_create(
                    GroupCreateParams(
                        conversation_id=req["conversation_id"],
                        member_ids=req["member_ids"],
                        admin_ids=req["admin_ids"],
                        title=req.get("title"),
                        sender_id=req.get("sender_id"),
                    )
                )
                result = {
                    "request_body": p["request_body"],
                    "conversation_key_b64": base64.b64encode(bytes(p["conversation_key"])).decode("ascii"),
                    "conversation_key_version": p["conversation_key_version"],
                }
            elif op == "prepare_group_title_change":
                ck_b64 = req.get("conversation_key_b64")
                p = chats[req["chat_id"]].prepare_group_title_change(
                    GroupTitleChangeParams(
                        req["conversation_id"],
                        req["new_title"],
                        sender_id=req.get("sender_id"),
                        conversation_key=base64.b64decode(ck_b64) if ck_b64 else None,
                        conversation_key_version=req.get("conversation_key_version"),
                    )
                )
                result = {"request_body": p["request_body"]}
            elif op == "prepare_group_description_change":
                ck_b64 = req.get("conversation_key_b64")
                p = chats[req["chat_id"]].prepare_group_description_change(
                    GroupDescriptionChangeParams(
                        req["conversation_id"],
                        req["new_description"],
                        sender_id=req.get("sender_id"),
                        conversation_key=base64.b64decode(ck_b64) if ck_b64 else None,
                        conversation_key_version=req.get("conversation_key_version"),
                    )
                )
                result = {"request_body": p["request_body"]}
            elif op == "prepare_group_admins_add":
                p = chats[req["chat_id"]].prepare_group_admins_add(
                    GroupAdminsAddParams(req["conversation_id"], req["user_ids"], sender_id=req.get("sender_id"))
                )
                result = {"request_body": p["request_body"]}
            elif op == "prepare_group_admins_remove":
                p = chats[req["chat_id"]].prepare_group_admins_remove(
                    GroupAdminsRemoveParams(req["conversation_id"], req["user_ids"], sender_id=req.get("sender_id"))
                )
                result = {"request_body": p["request_body"]}
            elif op == "prepare_group_invite_enable":
                p = chats[req["chat_id"]].prepare_group_invite_enable(
                    GroupInviteEnableParams(req["conversation_id"], req["invite_url"], sender_id=req.get("sender_id"))
                )
                result = {"request_body": p["request_body"]}
            elif op == "prepare_group_invite_disable":
                p = chats[req["chat_id"]].prepare_group_invite_disable(
                    GroupInviteDisableParams(req["conversation_id"], sender_id=req.get("sender_id"))
                )
                result = {"request_body": p["request_body"]}
            elif op == "prepare_group_members_remove":
                p = chats[req["chat_id"]].prepare_group_members_remove(
                    GroupMembersRemoveParams(
                        conversation_id=req["conversation_id"],
                        user_ids=req["user_ids"],
                        remaining_member_ids=req["remaining_member_ids"],
                        title=req.get("title"),
                        description=req.get("description"),
                        sender_id=req.get("sender_id"),
                    )
                )
                result = {
                    "request_body": p["request_body"],
                    "conversation_key_b64": base64.b64encode(bytes(p["conversation_key"])).decode("ascii"),
                    "conversation_key_version": p["conversation_key_version"],
                }
            elif op == "prepare_group_members_change":
                p = chats[req["chat_id"]].prepare_group_members_change(
                    GroupMembersChangeParams(
                        conversation_id=req["conversation_id"],
                        new_member_ids=req["new_member_ids"],
                        current_member_ids=req["current_member_ids"],
                        current_admin_ids=req["current_admin_ids"],
                        current_pending_member_ids=req["current_pending_member_ids"],
                        current_title=req.get("current_title"),
                        current_description=req.get("current_description"),
                        sender_id=req.get("sender_id"),
                    )
                )
                result = {
                    "request_body": p["request_body"],
                    "conversation_key_b64": base64.b64encode(bytes(p["conversation_key"])).decode("ascii"),
                    "conversation_key_version": p["conversation_key_version"],
                }
            elif op == "prepare_group_leave":
                p = chats[req["chat_id"]].prepare_group_leave(
                    GroupLeaveParams(req["conversation_id"], sender_id=req.get("sender_id"))
                )
                result = {"request_body": p["request_body"]}
            elif op == "decrypt_events":
                res = chats[req["chat_id"]].decrypt_events(DecryptEventsParams(req["events"]))
                keys_b64 = {str(k): base64.b64encode(bytes(v)).decode("ascii") for k, v in res["conversation_keys"]["keys"].items()}
                result = {
                    "events": res["events"],
                    "conversation_keys": {"keys": keys_b64},
                    "unverified_key_changes": res.get("unverified_key_changes", {}),
                    "undecryptable_key_changes": res.get("undecryptable_key_changes", {}),
                    "errors": res.get("errors", {}),
                }
            elif op == "decrypt_event_strict":
                fresh = Chat()
                fresh.set_reject_unverified(True)
                ckm = {str(k): base64.b64decode(v) for k, v in (req.get("conversation_keys") or {}).items()}
                rejected = False
                err_msg = None
                try:
                    fresh.decrypt_event(DecryptEventParams(req["event_b64"], ckm or None))
                except VerificationError as exc:
                    rejected = True
                    err_msg = str(exc)
                result = {"rejected": rejected, "error": err_msg}
            else:
                raise ValueError(f"Unknown op: {op}")
            print(json.dumps({"ok": True, "result": result}), flush=True)
        except Exception as exc:
            print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"}), flush=True)


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "live-worker":
        run_live_worker()
    elif len(sys.argv) == 3 and sys.argv[1] == "write":
        write_bundle(sys.argv[2])
    elif len(sys.argv) == 3 and sys.argv[1] == "verify":
        verify_bundle(sys.argv[2])
    else:
        sys.exit("Usage: python_parity.py <write|verify> <path> | live-worker")
