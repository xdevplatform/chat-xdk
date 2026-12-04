#!/usr/bin/env python3
"""Produce and verify cross-edition interop bundles using the Python binding.

Used in CI to verify bidirectional key-blob and ciphertext compatibility
between Linux ARM64 Go builds and the Python edition.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import sys

from chat_xdk import (
    Chat,
    ConversationKeyChangeParams,
    DecryptEventParams,
    DecryptEventsParams,
    DecryptFileParams,
    DecryptFileWithKeyParams,
    EncryptFileParams,
    EncryptFileWithKeyParams,
    EncryptMessageParams,
    EncryptReplyParams,
    ImportKeysParams,
    SetIdentityParams,
    encrypted_file_size,
)

ENFORCED_SEQUENCE = "2100000000000000000"


def _thrift_string_field(field_id: int, value: str) -> bytes:
    raw = value.encode("utf-8")
    return b"\x0b" + field_id.to_bytes(2, "big") + len(raw).to_bytes(4, "big") + raw


def _thrift_struct_field(field_id: int, body: bytes) -> bytes:
    return b"\x0c" + field_id.to_bytes(2, "big") + body


def _deliver_event(event_b64: str, sequence_id: str) -> str:
    return base64.b64encode(_thrift_string_field(1, sequence_id) + base64.b64decode(event_b64)).decode("ascii")


def _deliver_action(action: dict, sender_id: str, conversation_id: str, sequence_id: str) -> str:
    signed = action["message_event_signature"]
    signature = (
        _thrift_string_field(1, signed["signature"])
        + _thrift_string_field(2, signed["public_key_version"])
        + _thrift_string_field(3, signed["signature_version"])
        + b"\x00"
    )
    delivered = (
        _thrift_string_field(1, sequence_id)
        + _thrift_string_field(2, action["message_id"])
        + _thrift_string_field(3, sender_id)
        + _thrift_string_field(4, conversation_id)
        + _thrift_struct_field(7, base64.b64decode(action["encoded_message_event_detail"]))
        + _thrift_struct_field(9, signature)
        + b"\x00"
    )
    return base64.b64encode(delivered).decode("ascii")


def produce_bundle(producer: str) -> dict:
    alice_id = "7201"
    bob_id = "7202"
    key_version = "1"
    media_hash_key = "cross-edition-py-media-1"
    message_text = "Hello from Python to Go ARM64 — café 🔐"
    reply_text = "Threaded reply from Python"

    alice = Chat()
    alice_reg = alice.generate_keypairs()["public_key"]
    alice.set_identity(SetIdentityParams(alice_id, key_version))
    alice.set_cache_keys(True)

    bob = Chat()
    bob_reg = bob.generate_keypairs()["public_key"]
    bob_exported = bob.export_keys()
    assert len(bob_exported) == 64

    prepared = alice.prepare_conversation_key_change(
        ConversationKeyChangeParams(
            [
                {
                    "user_id": alice_id,
                    "identity_public_key": alice_reg["public_key"],
                    "public_key_version": key_version,
                },
                {
                    "user_id": bob_id,
                    "identity_public_key": bob_reg["public_key"],
                    "public_key_version": key_version,
                },
            ]
        )
    )
    bob_entry = next(k for k in prepared["conversation_participant_keys"] if k["user_id"] == bob_id)
    key_change_event = _deliver_action(
        prepared["action_signatures"][0], alice_id, prepared["conversation_id"], ENFORCED_SEQUENCE
    )

    media_plaintext = bytes((i * 37 + 13) & 0xFF for i in range(4096))
    enc_size = encrypted_file_size(len(media_plaintext))
    media_sha = base64.b64encode(hashlib.sha256(media_plaintext).digest()).decode("ascii")

    msg_payload = alice.encrypt_message(
        EncryptMessageParams(
            prepared["conversation_id"],
            message_text,
            attachments=[
                {
                    "attachment_type": "media",
                    "media_hash_key": media_hash_key,
                    "width": 640,
                    "height": 480,
                    "filesize_bytes": enc_size,
                    "filename": "sample.bin",
                    "media_type": 5,
                    "plaintext_sha256": media_sha,
                }
            ],
        )
    )
    msg_event = _deliver_event(msg_payload.event_b64, "2100000000000000002")

    media_encrypted = alice.encrypt_file(
        EncryptFileParams(media_plaintext, msg_payload.event_b64, media_hash_key)
    )
    standalone_key = bytes(0xA0 + i for i in range(32))
    standalone_encrypted = alice.encrypt_file_with_key(
        EncryptFileWithKeyParams(media_plaintext, standalone_key)
    )

    reply_payload = alice.encrypt_reply(
        EncryptReplyParams(prepared["conversation_id"], reply_text, reply_to_event=msg_event)
    )
    reply_event = _deliver_event(reply_payload.event_b64, "2100000000000000003")

    signed_data = b"cross-edition-python-signature-v1"
    signature = alice.sign(signed_data)

    return {
        "producer": producer,
        "alice_user_id": alice_id,
        "bob_user_id": bob_id,
        "key_version": key_version,
        "conversation_id": prepared["conversation_id"],
        "bob_private_keys_b64": base64.b64encode(bob_exported).decode("ascii"),
        "alice_public_key_record": {
            "public_key_version": key_version,
            "public_key": alice_reg["public_key"],
            "signing_public_key": alice_reg["signing_public_key"],
            "identity_public_key_signature": alice_reg["identity_public_key_signature"],
        },
        "key_change_event_b64": key_change_event,
        "encrypted_conversation_key_for_bob": bob_entry["encrypted_conversation_key"],
        "conversation_key_version": prepared["conversation_key_version"],
        "message_event_b64": msg_event,
        "message_text": message_text,
        "reply_event_b64": reply_event,
        "reply_text": reply_text,
        "media_hash_key": media_hash_key,
        "media_plaintext_b64": base64.b64encode(media_plaintext).decode("ascii"),
        "media_encrypted_whole_b64": base64.b64encode(media_encrypted).decode("ascii"),
        "media_encrypted_chunked_b64": "",
        "standalone_file_key_b64": base64.b64encode(standalone_key).decode("ascii"),
        "standalone_file_encrypted_b64": base64.b64encode(standalone_encrypted).decode("ascii"),
        "signed_data_b64": base64.b64encode(signed_data).decode("ascii"),
        "signature_b64": base64.b64encode(signature).decode("ascii"),
    }


def verify_bundle(bundle: dict) -> None:
    producer = bundle["producer"]
    bob = Chat()
    bob_keys = base64.b64decode(bundle["bob_private_keys_b64"])
    bob.import_keys(ImportKeysParams(bob_keys, signing_key_version=bundle["key_version"]))
    assert bob.export_keys() == bob_keys, f"[{producer}] export_keys round-trip mismatch"
    bob.set_identity(SetIdentityParams(bundle["bob_user_id"], bundle["key_version"]))
    bob.set_cache_keys(True)

    rec = bundle["alice_public_key_record"]
    assert bob.verify_key_binding(
        rec["public_key"], rec["signing_public_key"], rec["identity_public_key_signature"]
    ), f"[{producer}] key binding failed"
    assert bob.verify(
        rec["signing_public_key"],
        base64.b64decode(bundle["signature_b64"]),
        base64.b64decode(bundle["signed_data_b64"]),
    ), f"[{producer}] signature verify failed"

    unwrapped = bob.decrypt_conversation_key(bundle["encrypted_conversation_key_for_bob"])
    assert len(unwrapped) == 32

    bob.add_public_keys({bundle["alice_user_id"]: [rec]})
    batch = bob.decrypt_events(
        DecryptEventsParams(
            [
                bundle["key_change_event_b64"],
                bundle["message_event_b64"],
                bundle["reply_event_b64"],
            ]
        )
    )
    assert not batch["errors"], f"[{producer}] batch errors: {batch['errors']}"
    assert batch["conversation_keys"]["latest_version"] == bundle["conversation_key_version"]
    assert batch["conversation_keys"]["keys"][bundle["conversation_key_version"]] == unwrapped

    msgs = [row["event"] for row in batch["events"] if row["event"]["type"] == "Message"]
    assert len(msgs) == 2
    assert all(m["verified"] for m in msgs)
    assert msgs[0]["content"]["text"] == bundle["message_text"]
    assert msgs[1]["content"]["text"] == bundle["reply_text"]

    single = bob.decrypt_event(DecryptEventParams(bundle["message_event_b64"]))
    assert single["verified"] and single["content"]["text"] == bundle["message_text"]

    expected_media = base64.b64decode(bundle["media_plaintext_b64"])
    decrypted_whole = bob.decrypt_file(
        DecryptFileParams(
            base64.b64decode(bundle["media_encrypted_whole_b64"]),
            bundle["message_event_b64"],
            None,
            bundle["media_hash_key"],
        )
    )
    assert decrypted_whole == expected_media

    if bundle.get("media_encrypted_chunked_b64"):
        decrypted_chunked = bob.decrypt_file(
            DecryptFileParams(
                base64.b64decode(bundle["media_encrypted_chunked_b64"]),
                bundle["message_event_b64"],
                None,
                bundle["media_hash_key"],
            )
        )
        assert decrypted_chunked == expected_media

    decrypted_standalone = bob.decrypt_file_with_key(
        DecryptFileWithKeyParams(
            base64.b64decode(bundle["standalone_file_encrypted_b64"]),
            base64.b64decode(bundle["standalone_file_key_b64"]),
        )
    )
    assert decrypted_standalone == expected_media


def main(argv: list[str]) -> int:
    if len(argv) < 3 or argv[1] not in ("write", "verify"):
        print("usage: interop_bundle.py {write <out.json> | verify <in.json> [...]}", file=sys.stderr)
        return 2

    if argv[1] == "write":
        out_path = argv[2]
        bundle = produce_bundle(os.environ.get("CHAT_XDK_INTEROP_PRODUCER", "python"))
        verify_bundle(bundle)
        out_dir = os.path.dirname(out_path)
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(bundle, f, indent=2)
        print(f"python: wrote and self-verified {out_path} ({bundle['producer']})")
        return 0

    for path in argv[2:]:
        with open(path, "r", encoding="utf-8") as f:
            bundle = json.load(f)
        verify_bundle(bundle)
        print(f"python: verified {path} from {bundle['producer']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
