"""Tests for conversation key fetch (GET /2/chat/conversations/:id/keys) and
send-problem recovery (conversation-key-out-of-date, recipient-key-changed)."""

import base64
import os
import sys
import time
import unittest

from features_support import keep_offline
from test_key_change_signers import (
    ENFORCED_SEQUENCE,
    KEY_VERSION,
    _KeyChange,
    _Party,
    _delivered_action,
    _repo_root,
)

_PY_SRC = os.path.join(_repo_root(), "crates", "pyo3", "python")
if _PY_SRC not in sys.path:
    sys.path.insert(0, _PY_SRC)

try:
    import chat_xdk
except Exception as e:  # pragma: no cover
    chat_xdk = None
    _IMPORT_ERROR = e


def _pk_record(party: _Party, version: str = KEY_VERSION) -> dict:
    key = party.signing_key
    return {
        "public_key_version": version,
        "public_key": key["identity_public_key"],
        "signing_public_key": key["public_key"],
        "identity_public_key_signature": key["identity_public_key_signature"],
    }


def _pk_map(*parties: _Party) -> dict:
    return {p.user_id: [_pk_record(p, p.signing_key["public_key_version"])] for p in parties}


def _with_identity(user_id: str, version: str = KEY_VERSION) -> _Party:
    p = _Party(user_id)
    p.signing_key["public_key_version"] = version
    p.public_key["public_key_version"] = version
    p.chat.set_identity(chat_xdk.SetIdentityParams(user_id, version))
    return p


def _key_record(signer: _Party, members: list, conversation_id: str):
    kc = _KeyChange(signer, members, conversation_id)
    return kc, {
        "key_version": kc.version,
        "conversation_id": conversation_id.replace(":", "-"),
        "encoded_event": kc.event_b64,
    }


@unittest.skipIf(chat_xdk is None, f"chat_xdk extension not built: {locals().get('_IMPORT_ERROR')}")
class ConversationKeysTests(unittest.TestCase):
    def setUp(self):
        self._offline = keep_offline()
        self._offline.__enter__()

    def tearDown(self):
        self._offline.__exit__(None, None, None)

    def test_happy_path_cold_cache_send_and_decrypt(self):
        alice = _with_identity("100")
        bob = _with_identity("200")
        bob.chat.set_cache_keys(True)
        kc, rec = _key_record(bob, [alice, bob], "100:200")

        calls = []
        alice.chat.set_resolve_public_keys(
            lambda ids: {uid: _pk_map(bob)[uid] for uid in ids if uid == "200"}
        )

        def fetch_keys(conv_id, versions):
            calls.append((conv_id, list(versions)))
            return {"data": [rec], "meta": {"result_count": 1}}

        alice.chat.set_resolve_conversation_keys(fetch_keys)

        sent1 = alice.chat.encrypt_message(
            chat_xdk.EncryptMessageParams("100:200", "hello from python")
        )
        self.assertEqual(sent1.conversation_key_version, kc.version)
        self.assertEqual(calls, [("100-200", [])])

        # Second send hits cache.
        sent2 = alice.chat.encrypt_message(chat_xdk.EncryptMessageParams("100-200", "cached"))
        self.assertEqual(sent2.conversation_key_version, kc.version)
        self.assertEqual(len(calls), 1)

        # Bob decrypts Alice's message.
        bob.chat.add_public_keys(_pk_map(alice))
        dec = bob.chat.decrypt_events(chat_xdk.DecryptEventsParams([sent1.event_b64]))
        self.assertEqual(dec["errors"], {})
        self.assertEqual(len(dec["events"]), 1)
        self.assertEqual(dec["events"][0]["event"]["content"]["text"], "hello from python")

    def test_key_versions_chunking_and_200_with_errors(self):
        alice = _with_identity("100")
        calls = []

        def fetch_keys(conv_id, versions):
            calls.append((conv_id, list(versions)))
            return {"errors": [{"type": "https://api.x.com/2/problems/resource-not-found"}]}

        alice.chat.set_resolve_conversation_keys(fetch_keys)
        versions = [str(1001 + i) for i in range(22)]
        res = alice.chat.refresh_conversation_keys("100:200", versions)
        self.assertEqual(res["errors"], {})
        self.assertIsNone(res["conversation_keys"]["latest_version"])
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0][0], "100-200")
        self.assertEqual(len(calls[0][1]), 20)
        self.assertEqual(len(calls[1][1]), 2)

        with self.assertRaises(chat_xdk.InvalidInputError):
            alice.chat.refresh_conversation_keys("100-200", ["0"])

        # Direct 200-with-errors envelope ingestion.
        empty = alice.chat.add_conversation_keys(
            {"errors": [{"type": "https://api.x.com/2/problems/resource-not-found"}]}
        )
        self.assertEqual(empty["errors"], {})
        self.assertIsNone(empty["conversation_keys"]["latest_version"])

    def test_tampered_or_mismatched_encoded_event_rejected(self):
        alice = _with_identity("100")
        bob = _with_identity("200")
        alice.chat.add_public_keys(_pk_map(bob))
        _kc, rec = _key_record(bob, [alice, bob], "100:200")

        raw = bytearray(base64.b64decode(rec["encoded_event"]))
        raw[-5] ^= 0xFF
        tampered = dict(rec, encoded_event=base64.b64encode(bytes(raw)).decode("ascii"))
        wrong_ver = dict(rec, key_version="999999")
        wrong_conv = dict(rec, conversation_id="100-300")

        added = alice.chat.add_conversation_keys([tampered, wrong_ver, wrong_conv])
        self.assertEqual(len(added["errors"]), 3)
        self.assertIsNone(added["conversation_keys"]["latest_version"])
        with self.assertRaises(chat_xdk.InvalidStateError):
            alice.chat.encrypt_message(chat_xdk.EncryptMessageParams("100-200", "blocked"))

    def test_recover_send_both_problems_and_decrypt_missing_key_hook(self):
        alice = _with_identity("100")
        bob_v1 = _with_identity("200", "1")
        bob_v2 = _with_identity("200", "2")
        alice.chat.add_public_keys(_pk_map(bob_v1))

        _kc1, rec1 = _key_record(bob_v1, [alice, bob_v1], "100:200")
        time.sleep(0.005)
        kc2, rec2 = _key_record(bob_v1, [alice, bob_v1], "100:200")

        alice.chat.add_conversation_keys([rec1])
        alice.chat.set_resolve_conversation_keys(lambda _cid, _vers: {"data": [rec2]})

        recov1 = alice.chat.recover_send(
            chat_xdk.RecoverSendParams(
                "100-200", "https://api.x.com/2/problems/conversation-key-out-of-date"
            )
        )
        self.assertEqual(recov1["action"], "Reencrypt")
        self.assertEqual(recov1["conversation_key_version"], kc2.version)

        retried = alice.chat.encrypt_message(chat_xdk.EncryptMessageParams("100-200", "retried"))
        self.assertEqual(retried.conversation_key_version, kc2.version)

        # Recipient rotated to v2 -> recipient-key-changed.
        alice.chat.set_resolve_public_keys(lambda _ids: _pk_map(alice, bob_v2))
        recov2 = alice.chat.recover_send(
            chat_xdk.RecoverSendParams(
                "100-200",
                "https://api.x.com/2/problems/recipient-key-changed",
                conversation_key_version="9000000000002",
            )
        )
        self.assertEqual(recov2["action"], "RotateKey")
        self.assertEqual(recov2["conversation_key_version"], "9000000000002")
        bob_entry = next(
            k for k in recov2["key_change"]["conversation_participant_keys"] if k["user_id"] == "200"
        )
        self.assertEqual(bob_entry["public_key_version"], "2")

        after = alice.chat.encrypt_message(chat_xdk.EncryptMessageParams("100-200", "after rotate"))
        self.assertEqual(after.conversation_key_version, "9000000000002")

        # Bob v2 decrypts via decrypt_events + resolve_conversation_keys hook.
        bob_v2.chat.add_public_keys(_pk_map(alice))
        kc_event = _delivered_action(
            recov2["key_change"]["action_signatures"][0],
            "100",
            "100:200",
            ENFORCED_SEQUENCE,
        )
        bob_v2.chat.set_resolve_conversation_keys(
            lambda cid, vers: [
                {
                    "key_version": "9000000000002",
                    "conversation_id": cid,
                    "encoded_event": kc_event,
                }
            ]
            if vers == ["9000000000002"]
            else []
        )
        dec = bob_v2.chat.decrypt_events(chat_xdk.DecryptEventsParams([after.event_b64]))
        self.assertEqual(dec["errors"], {})
        self.assertEqual(len(dec["events"]), 1)
        self.assertEqual(dec["events"][0]["event"]["content"]["text"], "after rotate")


if __name__ == "__main__":
    unittest.main()
