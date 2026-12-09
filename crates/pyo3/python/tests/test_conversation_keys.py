"""Tests for conversation key fetch and send-problem recovery."""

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
        "conversation_id": conversation_id,
        "encoded_event": kc.event_b64,
    }


@unittest.skipIf(chat_xdk is None, f"chat_xdk extension not built: {locals().get('_IMPORT_ERROR')}")
class ConversationKeysTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        keep_offline()

    def test_cold_cache_send_fetches_via_hooks_with_rest_id(self):
        alice = _with_identity("100")
        bob = _with_identity("200")
        kc, rec = _key_record(bob, [alice, bob], "100:200")

        calls = []

        def fetch_keys(conv_id, versions):
            calls.append((conv_id, list(versions)))
            return [rec]

        bob_pks = _pk_map(bob)
        alice.chat.set_resolve_public_keys(
            lambda ids: {uid: bob_pks[uid] for uid in ids if uid in bob_pks}
        )
        alice.chat.set_resolve_conversation_keys(fetch_keys)

        sent1 = alice.chat.encrypt_message(
            chat_xdk.EncryptMessageParams("100:200", "cold cache send")
        )
        self.assertEqual(sent1.conversation_key_version, kc.version)
        self.assertEqual(calls, [("100-200", [])])

        # Signing and cache stay on canonical colon form ("100:200").
        bob.chat.set_cache_keys(True)
        bob.chat.add_public_keys(_pk_map(alice, bob))
        bob.chat.add_conversation_keys([rec])
        bob_dec = bob.chat.decrypt_events(chat_xdk.DecryptEventsParams([sent1.event_b64]))
        self.assertEqual(bob_dec["errors"], {})
        self.assertEqual(len(bob_dec["events"]), 1)
        self.assertEqual(bob_dec["events"][0]["event"]["conversation_id"], "100:200")
        self.assertEqual(bob_dec["events"][0]["event"]["content"]["text"], "cold cache send")

        # Warm cache avoids repeating hook call.
        sent2 = alice.chat.encrypt_message(chat_xdk.EncryptMessageParams("200", "warm cache"))
        self.assertEqual(sent2.conversation_key_version, kc.version)
        self.assertEqual(len(calls), 1)

    def test_decrypt_events_fetches_key_versions_and_handles_empty_and_partial_records(self):
        alice = _with_identity("100")
        bob = _with_identity("200")

        # Empty records list is a no-op (200-with-errors).
        self.assertIsNone(alice.chat.add_conversation_keys([]))

        kc1, rec1 = _key_record(bob, [alice, bob], "100:200")
        time.sleep(0.01)
        kc2, _rec2 = _key_record(bob, [alice, bob], "100:200")
        self.assertNotEqual(kc1.version, kc2.version)

        msg1 = bob.chat.encrypt_message(
            chat_xdk.EncryptMessageParams(
                "100-200", "under v1", conversation_key=kc1.key, conversation_key_version=kc1.version
            )
        )
        msg2 = bob.chat.encrypt_message(
            chat_xdk.EncryptMessageParams(
                "100-200", "under v2", conversation_key=kc2.key, conversation_key_version=kc2.version
            )
        )

        calls = []
        alice.chat.add_public_keys(_pk_map(bob))
        alice.chat.set_resolve_conversation_keys(
            lambda conv_id, versions: (calls.append((conv_id, list(versions))), [rec1])[1]
        )

        dec = alice.chat.decrypt_events(
            chat_xdk.DecryptEventsParams([msg1.event_b64, msg2.event_b64])
        )
        self.assertEqual(calls, [("100-200", [kc1.version, kc2.version])])
        self.assertEqual(len(dec["events"]), 1)
        self.assertEqual(dec["events"][0]["event"]["content"]["text"], "under v1")
        self.assertIn("1", dec["errors"])

    def test_tampered_and_mismatched_records_rejected_atomically(self):
        alice = _with_identity("100")
        bob = _with_identity("200")
        alice.chat.add_public_keys(_pk_map(bob))
        kc, rec = _key_record(bob, [alice, bob], "100:200")

        raw = bytearray(base64.b64decode(rec["encoded_event"]))
        raw[len(raw) // 2] ^= 0xFF
        tampered = {**rec, "encoded_event": base64.b64encode(bytes(raw)).decode()}
        wrong_ver = {**rec, "key_version": "999999"}
        wrong_conv = {**rec, "conversation_id": "100:999"}

        with self.assertRaises(chat_xdk.ChatXdkError):
            alice.chat.add_conversation_keys([tampered])
        with self.assertRaises(chat_xdk.ChatXdkError):
            alice.chat.add_conversation_keys([rec, wrong_ver])
        with self.assertRaises(chat_xdk.ChatXdkError):
            alice.chat.add_conversation_keys([wrong_conv])

        # Nothing cached from rejected atomic calls.
        with self.assertRaises(chat_xdk.InvalidStateError):
            alice.chat.encrypt_message(chat_xdk.EncryptMessageParams("100-200", "no key"))

        alice.chat.add_conversation_keys([rec])
        ok = alice.chat.encrypt_message(chat_xdk.EncryptMessageParams("100-200", "now ok"))
        self.assertEqual(ok.conversation_key_version, kc.version)

    def test_recover_send_both_problems(self):
        alice = _with_identity("100")
        bob_v1 = _with_identity("200", "1")
        bob_v2 = _with_identity("200", "2")
        alice.chat.add_public_keys(_pk_map(alice, bob_v1))

        kc1, rec1 = _key_record(bob_v1, [alice, bob_v1], "100:200")
        time.sleep(0.01)
        kc2, rec2 = _key_record(bob_v1, [alice, bob_v1], "100:200")
        self.assertGreater(int(kc2.version), int(kc1.version))

        alice.chat.add_conversation_keys([rec1])

        with self.assertRaises(chat_xdk.InvalidStateError):
            alice.chat.recover_send(
                chat_xdk.RecoverSendParams(
                    "100-200",
                    chat_xdk.SendProblem.CONVERSATION_KEY_OUT_OF_DATE,
                    conversation_keys=[rec1],
                )
            )

        recovery_calls = []

        def fetch_latest(cid, vers):
            recovery_calls.append((cid, list(vers)))
            return [rec2]

        alice.chat.set_resolve_conversation_keys(fetch_latest)
        recov1 = alice.chat.recover_send(
            chat_xdk.RecoverSendParams(
                "100:200", chat_xdk.SendProblem.CONVERSATION_KEY_OUT_OF_DATE
            )
        )
        self.assertEqual(recov1["action"], chat_xdk.SendRecoveryAction.REENCRYPT)
        self.assertEqual(recov1["conversation_key_version"], kc2.version)
        self.assertNotIn("key_change", recov1)
        self.assertEqual(recovery_calls, [("100-200", [])])

        retried = alice.chat.encrypt_message(chat_xdk.EncryptMessageParams("100-200", "retried"))
        self.assertEqual(retried.conversation_key_version, kc2.version)

        alice.chat.set_resolve_public_keys(lambda _ids: _pk_map(alice, bob_v2))
        recov2 = alice.chat.recover_send(
            chat_xdk.RecoverSendParams("100-200", chat_xdk.SendProblem.RECIPIENT_KEY_CHANGED)
        )
        self.assertEqual(recov2["action"], chat_xdk.SendRecoveryAction.ROTATE_KEY)
        self.assertEqual(
            recov2["conversation_key_version"], recov2["key_change"]["conversation_key_version"]
        )
        self.assertTrue(
            any(
                pk["user_id"] == "200" and pk["public_key_version"] == "2"
                for pk in recov2["key_change"]["conversation_participant_keys"]
            )
        )

        after = alice.chat.encrypt_message(chat_xdk.EncryptMessageParams("100-200", "after rotate"))
        self.assertEqual(after.conversation_key_version, recov2["conversation_key_version"])

        kc_event = _delivered_action(
            recov2["key_change"]["action_signatures"][0],
            alice.user_id,
            "100:200",
            ENFORCED_SEQUENCE,
        )
        bob_v2.chat.add_public_keys(_pk_map(alice))
        dec = bob_v2.chat.decrypt_events(
            chat_xdk.DecryptEventsParams([kc_event, after.event_b64])
        )
        self.assertEqual(dec["errors"], {})
        self.assertEqual(len(dec["events"]), 2)
        self.assertEqual(dec["events"][1]["event"]["content"]["text"], "after rotate")

        app_owner = _with_identity("9200")
        app_entry = {
            "client_app_id": "app-recover",
            "owner_id": app_owner.user_id,
            "public_key_version": app_owner.signing_key["public_key_version"],
            "public_key": app_owner.signing_key["identity_public_key"],
            "signing_public_key": app_owner.signing_key["public_key"],
            "identity_public_key_signature": app_owner.signing_key["identity_public_key_signature"],
        }
        bob_v2_with_app = dict(_pk_map(alice, bob_v2))
        bob_v2_with_app[bob_v2.user_id] = [
            {**bob_v2_with_app[bob_v2.user_id][0], "connected_apps": [app_entry]}
        ]
        alice.chat.set_resolve_public_keys(lambda _ids: bob_v2_with_app)
        recov3 = alice.chat.recover_send(
            chat_xdk.RecoverSendParams(
                "100-200", chat_xdk.SendProblem.CONNECTED_APP_KEYS_CHANGED
            )
        )
        self.assertEqual(recov3["action"], chat_xdk.SendRecoveryAction.ROTATE_KEY)
        app_keys = recov3["key_change"]["connected_app_conversation_keys"]
        self.assertEqual(len(app_keys), 1)
        self.assertEqual(app_keys[0]["user_id"], app_owner.user_id)
        self.assertEqual(
            app_owner.chat.decrypt_conversation_key(app_keys[0]["encrypted_conversation_key"]),
            recov3["key_change"]["conversation_key"],
        )

    def test_group_id_unchanged_in_hook_across_send_metadata_and_decrypt(self):
        alice = _with_identity("100")
        bob = _with_identity("200")
        kc, group_rec = _key_record(bob, [alice, bob], "g900")
        alice.chat.add_public_keys(_pk_map(bob))

        calls = []

        def fetch_keys(conv_id, versions):
            calls.append((conv_id, list(versions)))
            return [group_rec]

        alice.chat.set_resolve_conversation_keys(fetch_keys)

        # Cold-cache group reply passes "g900" unchanged.
        reply = alice.chat.encrypt_reply(
            chat_xdk.EncryptReplyParams("g900", "group reply", reply_to_sequence_id="seq-1")
        )
        self.assertEqual(reply.conversation_key_version, kc.version)
        self.assertEqual(calls, [("g900", [])])

        # Cold-cache group metadata change passes "g900" unchanged.
        calls.clear()
        alice.chat.set_cache_keys(False)
        alice.chat.set_cache_keys(True)
        title = alice.chat.prepare_group_title_change(
            chat_xdk.GroupTitleChangeParams("g900", "New Title")
        )
        self.assertTrue(len(title["encrypted_value"]) > 0)
        self.assertEqual(calls, [("g900", [])])

        # Bob's cold decrypt of the group reply passes "g900" + [kc.version] unchanged.
        bob_calls = []
        bob.chat.add_public_keys(_pk_map(alice, bob))
        bob.chat.set_resolve_conversation_keys(
            lambda conv_id, versions: (bob_calls.append((conv_id, list(versions))), [group_rec])[1]
        )
        dec = bob.chat.decrypt_events(chat_xdk.DecryptEventsParams([reply.event_b64]))
        self.assertEqual(dec["errors"], {})
        self.assertEqual(len(dec["events"]), 1)
        self.assertEqual(dec["events"][0]["event"]["conversation_id"], "g900")
        self.assertEqual(bob_calls, [("g900", [kc.version])])

    def test_target_event_cold_cache_and_multi_conversation_isolation(self):
        alice = _with_identity("100")
        bob = _with_identity("200")
        dm_kc, dm_rec = _key_record(bob, [alice, bob], "100:200")
        grp_kc, grp_rec = _key_record(bob, [alice, bob], "g900")
        alice.chat.add_public_keys(_pk_map(alice, bob))

        calls = []

        def fetch(conv_id, versions):
            calls.append((conv_id, list(versions)))
            if conv_id == "100-200":
                return [dm_rec]
            if conv_id == "g900":
                return [grp_rec]
            return []

        alice.chat.set_resolve_conversation_keys(fetch)
        base_msg = alice.chat.encrypt_message(chat_xdk.EncryptMessageParams("100:200", "target"))
        grp_msg = alice.chat.encrypt_message(chat_xdk.EncryptMessageParams("g900", "group"))
        seq_bytes = b"2100000000000000001"
        delivered_target = base64.b64encode(
            b"\x0b\x00\x01" + len(seq_bytes).to_bytes(4, "big") + seq_bytes + base64.b64decode(base_msg.event_b64)
        ).decode()

        # Cold-cache reaction and edit targeting target_event without conversation_id.
        calls.clear()
        alice.chat.set_cache_keys(False)
        alice.chat.set_cache_keys(True)
        add_r = alice.chat.encrypt_add_reaction(
            chat_xdk.EncryptReactionParams(delivered_target, "👍")
        )
        self.assertEqual(add_r.conversation_key_version, dm_kc.version)
        self.assertEqual(calls, [("100-200", [])])

        calls.clear()
        alice.chat.set_cache_keys(False)
        alice.chat.set_cache_keys(True)
        edit = alice.chat.encrypt_edit(
            chat_xdk.EncryptEditParams(delivered_target, "edited")
        )
        self.assertEqual(edit.conversation_key_version, dm_kc.version)
        self.assertEqual(calls, [("100-200", [])])

        # Multi-conversation batch: tampered g900 record must not poison 100-200.
        bad_grp = dict(grp_rec)
        bad_grp["encoded_event"] = "AAAA"
        bob.chat.add_public_keys(_pk_map(alice, bob))
        bob.chat.set_resolve_conversation_keys(
            lambda cid, _v: [dm_rec] if cid == "100-200" else ([bad_grp] if cid == "g900" else [])
        )
        isolated = bob.chat.decrypt_events(
            chat_xdk.DecryptEventsParams([base_msg.event_b64, grp_msg.event_b64])
        )
        self.assertEqual(len(isolated["events"]), 1)
        self.assertEqual(isolated["events"][0]["event"]["conversation_id"], "100:200")
        self.assertIn("1", isolated["errors"])


if __name__ == "__main__":
    unittest.main()
