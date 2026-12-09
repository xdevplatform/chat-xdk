"""Other users' public keys: the signing keys a batch reports missing, the
records ``add_public_keys`` stores, the keys the prepare calls read from the
store, and the hook that fetches what is missing."""

import os
import sys
import unittest

from features_support import keep_offline
from test_key_cache import _send_version, _signed_in
from test_key_change_signers import GROUP, KEY_VERSION, _KeyChange, _message, _Party, _repo_root

_PY_SRC = os.path.join(_repo_root(), "crates", "pyo3", "python")
if _PY_SRC not in sys.path:
    sys.path.insert(0, _PY_SRC)

# The tests are skipped where the extension is not built, so the import may
# fail here without failing the run.
try:
    import chat_xdk
except Exception as e:  # pragma: no cover
    chat_xdk = None
    _IMPORT_ERROR = e


def _record(party: _Party) -> dict:
    """The record the X API returns for ``party``'s keys, with a field the
    SDK does not read."""
    key = party.signing_key
    return {
        "public_key_version": KEY_VERSION,
        "public_key": key["identity_public_key"],
        "signing_public_key": key["public_key"],
        "identity_public_key_signature": key["identity_public_key_signature"],
        "juicebox_config": {"realms": [{"id": "realm-1", "address": "https://realm.example"}]},
    }


def _records(*parties: _Party) -> dict:
    """The records of ``parties``, by user id."""
    return {party.user_id: [_record(party)] for party in parties}


class _Directory:
    """A hook that answers from the records of ``parties`` and keeps the
    user ids of each call it gets."""

    def __init__(self, *parties: _Party):
        self.records = _records(*parties)
        self.calls = []

    def __call__(self, user_ids: list) -> dict:
        self.calls.append(list(user_ids))
        return {user_id: self.records[user_id] for user_id in user_ids if user_id in self.records}


def _texts(result: dict) -> list:
    """The text of each message among a result's events."""
    events = [decrypted["event"] for decrypted in result["events"]]
    return [event["content"]["text"] for event in events if event["type"] == "Message"]


def _recipients(prepared: dict) -> list:
    """The users a prepared change encrypted its key to, sorted."""
    return sorted(key["user_id"] for key in prepared["conversation_participant_keys"])


# Each prepare call that makes a conversation key, as user 5001 makes it with
# the public keys it is given, and the users it names to encrypt the key to.
# A conversation for each call: a key version is the time in milliseconds, so
# two calls for one conversation can make the same version.
_PREPARES = {
    "group create": (
        lambda chat, public_keys: chat.prepare_group_create(
            chat_xdk.GroupCreateParams(public_keys, "g910", ["5001", "5002"], ["5001"])
        ),
        ["5001", "5002"],
    ),
    "member add": (
        lambda chat, public_keys: chat.prepare_group_members_change(
            chat_xdk.GroupMembersChangeParams(
                public_keys, "g911", ["5004"], ["5001", "5002"], ["5001"], []
            )
        ),
        ["5001", "5002", "5004"],
    ),
    "member removal": (
        lambda chat, public_keys: chat.prepare_group_members_remove(
            chat_xdk.GroupMembersRemoveParams(
                public_keys, "g912", ["5004"], remaining_member_ids=["5001", "5002"]
            )
        ),
        ["5001", "5002"],
    ),
    "key change": (
        lambda chat, public_keys: chat.prepare_conversation_key_change(
            chat_xdk.ConversationKeyChangeParams(
                public_keys, conversation_id="g913", member_ids=["5001", "5002"]
            )
        ),
        ["5001", "5002"],
    ),
    # A one-to-one names its two users by its id: here the other user's id.
    "one-to-one key change": (
        lambda chat, public_keys: chat.prepare_conversation_key_change(
            chat_xdk.ConversationKeyChangeParams(public_keys, conversation_id="5002")
        ),
        ["5001", "5002"],
    ),
}


class _PublicKeysTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if chat_xdk is None:  # pragma: no cover
            raise unittest.SkipTest(
                f"chat_xdk extension not importable in this Python: {_IMPORT_ERROR!r}"
            )
        keep_offline()


class TestMissingPublicKeys(_PublicKeysTest):
    def setUp(self):
        # An admin rotates a group's key, a member sends a message under it,
        # and the bot receives both.
        self.admin = _Party("5001")
        self.member = _Party("5002")
        self.bot = _signed_in("5003")
        self.change = _KeyChange(self.admin, [self.admin, self.member, self.bot], GROUP)
        self.events = [
            self.change.event_b64,
            _message(self.member, GROUP, self.change, "hello group"),
        ]

    def _decrypt(self, signing_keys=None) -> dict:
        """The bot's ``decrypt_events`` of the page with ``signing_keys``."""
        return self.bot.chat.decrypt_events(
            chat_xdk.DecryptEventsParams(self.events, signing_keys=signing_keys)
        )

    def _missing(self, index: str, party: _Party) -> dict:
        """``missing_signing_keys`` when only the event at ``index`` lacked
        its signing key, ``party``'s."""
        return {index: {"user_id": party.user_id, "public_key_version": KEY_VERSION}}

    def test_a_batch_reports_the_signing_keys_it_lacked_and_whose_keys_to_fetch(self):
        result = self._decrypt()

        self.assertEqual(result["events"], [])
        self.assertEqual(
            result["missing_signing_keys"],
            {**self._missing("0", self.admin), **self._missing("1", self.member)},
        )
        self.assertEqual(self.bot.chat.missing_public_keys(result), ["5001", "5002"])
        # Nothing was added: asked again at once, neither user is listed.
        self.assertEqual(self.bot.chat.missing_public_keys(result), [])

        # With the member's keys given, only the admin's is missing.
        result = self._decrypt([self.member.signing_key])
        self.assertEqual(result["missing_signing_keys"], self._missing("0", self.admin))

    def test_missing_public_keys_reads_the_missing_signing_keys_in_batch_order(self):
        missing = {
            "10": {"user_id": "5002", "public_key_version": "1"},
            "2": {"user_id": "5001", "public_key_version": "1"},
            "3": {"user_id": "5002", "public_key_version": "1"},
        }
        # The order is that of the event indices as numbers, each user once.
        self.assertEqual(self.bot.chat.missing_public_keys(missing), ["5001", "5002"])
        self.assertEqual(self.bot.chat.missing_public_keys({}), [])
        with self.assertRaises(chat_xdk.InvalidInputError):
            self.bot.chat.missing_public_keys({"0": "5001"})

    def test_add_public_keys_stores_the_records_the_api_returns(self):
        bot = self.bot.chat
        # A record without its signing key is left out.
        bot.add_public_keys({"5001": [dict(_record(self.admin), signing_public_key=None)]})
        self.assertEqual(self._decrypt()["events"], [])

        # A key version may be a number.
        bot.add_public_keys(
            {
                "5001": [_record(self.admin)],
                "5002": [dict(_record(self.member), public_key_version=int(KEY_VERSION))],
            }
        )
        bot.add_public_keys(None)
        result = self._decrypt()
        self.assertEqual(result["errors"], {})
        self.assertEqual(result["missing_signing_keys"], {})
        self.assertEqual(_texts(result), ["hello group"])

        with self.assertRaises(chat_xdk.InvalidInputError):
            bot.add_public_keys([_record(self.admin)])

    def test_decrypt_events_fetches_missing_keys_through_the_hook_and_decrypts_once_more(self):
        hook = _Directory(self.admin, self.member)
        self.bot.chat.set_resolve_public_keys(hook)

        result = self._decrypt()
        self.assertEqual(result["errors"], {})
        self.assertEqual(result["missing_signing_keys"], {})
        self.assertEqual(_texts(result), ["hello group"])
        self.assertEqual(hook.calls, [["5001", "5002"]])

        # Setting the hook turned the key cache on: a send finds the key of
        # the key change that verified.
        self.assertEqual(_send_version(self.bot, GROUP), self.change.version)

        # The keys are stored: the next batch needs no lookup.
        self._decrypt()
        self.assertEqual(len(hook.calls), 1)

    def test_the_hook_is_not_called_for_keys_that_were_passed_or_that_it_could_not_find(self):
        # The hook knows the admin alone.
        hook = _Directory(self.admin)
        self.bot.chat.set_resolve_public_keys(hook)

        # Signing keys that are passed are what the call verifies with.
        result = self._decrypt([self.member.signing_key])
        self.assertEqual(result["missing_signing_keys"], self._missing("0", self.admin))
        self.assertEqual(hook.calls, [])

        # The member's keys are not found: the result says so, and the next
        # call does not ask again.
        result = self._decrypt()
        self.assertEqual(result["missing_signing_keys"], self._missing("1", self.member))
        self.assertEqual(hook.calls, [["5001", "5002"]])
        self._decrypt()
        self.assertEqual(len(hook.calls), 1)

    def test_a_hook_that_returns_none_adds_nothing(self):
        calls = []
        self.bot.chat.set_resolve_public_keys(calls.append)

        result = self._decrypt()
        self.assertEqual(len(result["missing_signing_keys"]), 2)
        self.assertEqual(calls, [["5001", "5002"]])

    def test_an_error_the_hook_raises_reaches_the_caller(self):
        def failing(user_ids):
            raise LookupError("directory down")

        self.bot.chat.set_resolve_public_keys(failing)
        with self.assertRaisesRegex(LookupError, "directory down"):
            self._decrypt()

        admin = _signed_in("5001")
        admin.chat.set_resolve_public_keys(failing)
        prepare, _ = _PREPARES["group create"]
        with self.assertRaisesRegex(LookupError, "directory down"):
            prepare(admin.chat, None)

    def test_a_hook_is_a_callable_or_none_and_removing_it_leaves_the_key_cache_on(self):
        bot = self.bot.chat
        with self.assertRaises(TypeError):
            bot.set_resolve_public_keys("5001")
        hook = _Directory(self.admin, self.member)
        bot.set_resolve_public_keys(hook)
        bot.set_resolve_public_keys(None)

        # Without a hook the batch is decrypted once, with the stored keys.
        result = self._decrypt()
        self.assertEqual(len(result["missing_signing_keys"]), 2)
        self.assertEqual(hook.calls, [])

        # The cache the hook turned on is still on: a key change that
        # verifies has its key cached.
        bot.add_public_keys(_records(self.admin, self.member))
        self._decrypt()
        self.assertEqual(_send_version(self.bot, GROUP), self.change.version)


class TestPreparePublicKeys(_PublicKeysTest):
    def test_public_keys_are_optional_and_the_fields_after_them_stay_required(self):
        create = chat_xdk.GroupCreateParams(conversation_id="g1", member_ids=["1"], admin_ids=["1"])
        self.assertIsNone(create.public_keys)
        self.assertIsNone(chat_xdk.GroupCreateParams(None, "g1", ["1"], ["1"]).public_keys)

        rotate = chat_xdk.ConversationKeyChangeParams(member_ids=["1", "2"])
        self.assertIsNone(rotate.public_keys)
        self.assertEqual(rotate.member_ids, ["1", "2"])
        self.assertIsNone(chat_xdk.ConversationKeyChangeParams([]).member_ids)

        remove = chat_xdk.GroupMembersRemoveParams(
            conversation_id="g1", user_ids=["3"], remaining_member_ids=["1"]
        )
        self.assertEqual(remove.remaining_member_ids, ["1"])
        remove.remaining_member_ids = ["1", "2"]
        self.assertEqual(remove.remaining_member_ids, ["1", "2"])
        self.assertIsNone(chat_xdk.GroupMembersRemoveParams([], "g1", ["3"]).remaining_member_ids)

        missing_required = [
            lambda: chat_xdk.GroupCreateParams(member_ids=["1"], admin_ids=["1"]),
            lambda: chat_xdk.GroupCreateParams(conversation_id="g1", admin_ids=["1"]),
            lambda: chat_xdk.GroupMembersChangeParams(
                conversation_id="g1", new_member_ids=[], current_member_ids=[], current_admin_ids=[]
            ),
            lambda: chat_xdk.GroupMembersRemoveParams(conversation_id="g1"),
            lambda: chat_xdk.GroupMembersRemoveParams(user_ids=["3"]),
        ]
        for make in missing_required:
            with self.assertRaises(TypeError):
                make()

    def test_prepare_calls_take_public_keys_from_the_store_when_none_are_passed(self):
        admin = _signed_in("5001")
        member = _Party("5002")
        joiner = _Party("5004")
        admin.chat.add_public_keys(_records(admin, member, joiner))

        for name, (prepare, members) in _PREPARES.items():
            with self.subTest(name):
                self.assertEqual(_recipients(prepare(admin.chat, None)), members)
                # An empty list is no public keys either.
                self.assertEqual(_recipients(prepare(admin.chat, [])), members)

        # The member decrypts the key a change holds for it.
        prepare, _ = _PREPARES["group create"]
        created = prepare(admin.chat, None)
        for_member = next(
            key for key in created["conversation_participant_keys"] if key["user_id"] == "5002"
        )
        key = member.chat.decrypt_conversation_key(for_member["encrypted_conversation_key"])
        self.assertEqual(bytes(key), bytes(created["conversation_key"]))

        prepare, _ = _PREPARES["one-to-one key change"]
        self.assertEqual(prepare(admin.chat, None)["conversation_id"], "5001:5002")

    def test_a_prepare_call_names_the_members_whose_public_keys_are_not_stored(self):
        admin = _signed_in("5001")
        admin.chat.add_public_keys(_records(admin))

        for name, (prepare, _) in _PREPARES.items():
            with self.subTest(name):
                with self.assertRaisesRegex(
                    chat_xdk.InvalidInputError,
                    r"no public keys are stored for user\(s\) 5002",
                ):
                    prepare(admin.chat, None)

        # Without members to read keys for, a call reports its empty public
        # keys as it does without a store.
        with self.assertRaisesRegex(
            chat_xdk.ChatXdkError,
            "public_keys is empty: pass the public keys of the remaining members",
        ):
            admin.chat.prepare_group_members_remove(
                chat_xdk.GroupMembersRemoveParams(None, GROUP, ["5004"])
            )
        with self.assertRaisesRegex(chat_xdk.ChatXdkError, "public_keys must not be empty"):
            admin.chat.prepare_conversation_key_change(
                chat_xdk.ConversationKeyChangeParams(conversation_id=GROUP)
            )

    def test_missing_public_keys_for_names_the_members_a_prepare_call_would_lack(self):
        admin = _signed_in("5001")
        admin.chat.add_public_keys(_records(admin))
        params = chat_xdk.GroupCreateParams(
            conversation_id=GROUP, member_ids=["5001", "5002"], admin_ids=["5001"]
        )

        self.assertEqual(admin.chat._missing_public_keys_for("group_create", params), ["5002"])
        # Nothing was added: asked again at once, the user is not listed.
        self.assertEqual(admin.chat._missing_public_keys_for("group_create", params), [])

        # A call that passes its public keys is missing none.
        params.public_keys = [admin.public_key]
        self.assertEqual(admin.chat._missing_public_keys_for("group_create", params), [])

        with self.assertRaises(chat_xdk.InvalidInputError):
            admin.chat._missing_public_keys_for("group_rename", params)
        with self.assertRaises(TypeError):
            admin.chat._missing_public_keys_for("conversation_key_change", params)

    def test_the_hook_supplies_the_public_keys_of_prepare_calls_that_pass_none(self):
        member = _Party("5002")
        joiner = _Party("5004")

        for name, (prepare, members) in _PREPARES.items():
            with self.subTest(name):
                admin = _signed_in("5001")
                hook = _Directory(admin, member, joiner)
                admin.chat.set_resolve_public_keys(hook)

                self.assertEqual(_recipients(prepare(admin.chat, None)), members)
                self.assertEqual(hook.calls, [members])

                # The keys are stored: the next call needs no lookup.
                prepare(admin.chat, None)
                self.assertEqual(len(hook.calls), 1)

    def test_public_keys_that_are_passed_are_used_without_the_hook(self):
        admin = _signed_in("5001")
        member = _Party("5002")
        hook = _Directory()
        admin.chat.set_resolve_public_keys(hook)
        passed = [admin.public_key, member.public_key]

        for name, (prepare, _) in _PREPARES.items():
            with self.subTest(name):
                self.assertEqual(_recipients(prepare(admin.chat, passed)), ["5001", "5002"])
                self.assertEqual(hook.calls, [])

    def test_connected_apps_are_kept_and_used_when_building_conversation_keys(self):
        admin = _signed_in("5001")
        member = _Party("5002")
        app_owner = _Party("9001")
        app = {
            "client_app_id": "app-1",
            "owner_id": app_owner.user_id,
            "public_key": app_owner.signing_key["identity_public_key"],
            "public_key_version": KEY_VERSION,
            "signing_public_key": app_owner.signing_key["public_key"],
            "identity_public_key_signature": app_owner.signing_key["identity_public_key_signature"],
        }
        member_record = {
            **_record(member),
            "connected_apps": [app],
            "connected_apps_version": "3",
            "connected_apps_binding_signature": "apps-sig",
        }
        admin.chat.add_public_keys({admin.user_id: [_record(admin)], member.user_id: [member_record]})

        # Group create omits connected_app_conversation_keys (1:1 only).
        created = admin.chat.prepare_group_create(
            chat_xdk.GroupCreateParams(conversation_id=GROUP, member_ids=["5001", "5002"], admin_ids=["5001"])
        )
        self.assertNotIn("connected_app_conversation_keys", created)

        # Slim PublicKeyInput (no connected_apps) in a 1:1 enriches from stored connected_apps.
        rotated = admin.chat.prepare_conversation_key_change(
            chat_xdk.ConversationKeyChangeParams(public_keys=[admin.public_key, member.public_key])
        )
        app_keys = rotated["connected_app_conversation_keys"]
        self.assertEqual([k["user_id"] for k in app_keys], ["9001"])
        ckey = app_owner.chat.decrypt_conversation_key(app_keys[0]["encrypted_conversation_key"])
        self.assertEqual(ckey, rotated["conversation_key"])

        # Verify request_body & rest_conversation_id on key change.
        self.assertEqual(rotated["rest_conversation_id"], "5001-5002")
        self.assertNotIn("conversation_key", rotated["request_body"])
        self.assertEqual(
            rotated["request_body"]["connected_app_conversation_keys"][0]["user_id"],
            "9001",
        )

        # Explicit empty connected_apps overrides stored connected_apps.
        opted_out = admin.chat.prepare_conversation_key_change(
            chat_xdk.ConversationKeyChangeParams(
                public_keys=[admin.public_key, {**member.public_key, "connected_apps": []}]
            )
        )
        self.assertNotIn("connected_app_conversation_keys", opted_out)
        self.assertNotIn("connected_app_conversation_keys", opted_out["request_body"])

        # Explicit PublicKeyInput with connected_apps works on a chat with no store,
        # and a broken connected-app entry is skipped and reported in skipped_connected_apps.
        fresh = _signed_in("5001")
        direct = fresh.chat.prepare_conversation_key_change(
            chat_xdk.ConversationKeyChangeParams(
                public_keys=[admin.public_key, {**member.public_key, "connected_apps": [app]}]
            )
        )
        self.assertEqual([k["user_id"] for k in direct["connected_app_conversation_keys"]], ["9001"])

        bad_app = {**app, "identity_public_key_signature": "A" * 86 + "=="}
        skipped = fresh.chat.prepare_conversation_key_change(
            chat_xdk.ConversationKeyChangeParams(
                public_keys=[admin.public_key, {**member.public_key, "connected_apps": [bad_app]}]
            )
        )
        self.assertNotIn("connected_app_conversation_keys", skipped)
        self.assertEqual(skipped["skipped_connected_apps"][0]["client_app_id"], "app-1")
        self.assertTrue(skipped["skipped_connected_apps"][0]["reason"])

        # Connected-app mode via set_identity(client_app_id=...): missing keys fails,
        # resolve_public_keys hook resolves participants automatically.
        app_owner.chat.set_identity(
            chat_xdk.SetIdentityParams(app_owner.user_id, KEY_VERSION, client_app_id="app-1")
        )
        with self.assertRaises(chat_xdk.InvalidInputError):
            app_owner.chat.encrypt_message(
                chat_xdk.EncryptMessageParams(
                    rotated["conversation_id"],
                    "missing keys",
                    conversation_key=bytes(ckey),
                    conversation_key_version=rotated["conversation_key_version"],
                )
            )

        directory = {admin.user_id: [_record(admin)], member.user_id: [member_record]}
        app_owner.chat.set_resolve_public_keys(
            lambda ids: {uid: directory[uid] for uid in ids if uid in directory}
        )
        sent = app_owner.chat.encrypt_message(
            chat_xdk.EncryptMessageParams(
                rotated["conversation_id"],
                "hello from connected app",
                conversation_key=bytes(ckey),
                conversation_key_version=rotated["conversation_key_version"],
            )
        )
        self.assertEqual(sent.rest_conversation_id, "5001-5002")
        self.assertEqual(sent.request_body["message_id"], sent.message_id)
        self.assertEqual(
            sent.request_body["encoded_message_create_event"],
            sent.encoded_message_create_event,
        )
        decrypted = admin.chat.decrypt_event(
            chat_xdk.DecryptEventParams(
                sent.event_b64,
                {rotated["conversation_key_version"]: bytes(ckey)},
            )
        )
        self.assertTrue(decrypted["verified"])
        self.assertEqual(decrypted["sender_id"], member.user_id)
        self.assertEqual(decrypted["content"]["text"], "hello from connected app")

        read_action = app_owner.chat.prepare_mark_conversation_read(
            chat_xdk.MarkConversationReadParams(
                rotated["conversation_id"],
                "2011626338877079553",
            )
        )
        self.assertEqual(read_action["rest_conversation_id"], "5001-5002")
        self.assertEqual(len(read_action["request_body"]["action_signatures"]), 1)
        sig = read_action["action_signatures"][0]["message_event_signature"]
        self.assertEqual(list(sig.keys()), ["third_party_app_signature"])
        tp = sig["third_party_app_signature"]
        self.assertEqual(
            sorted(tp.keys()),
            [
                "client_application_id",
                "owner_user_id",
                "public_key_version",
                "signature",
                "signature_version",
            ],
        )
        self.assertEqual(tp["client_application_id"], "app-1")
        self.assertEqual(tp["owner_user_id"], app_owner.user_id)
        self.assertTrue(tp["signature"])
        self.assertTrue(tp["signature_version"])
        self.assertTrue(tp["public_key_version"])
        self.assertEqual(
            read_action["request_body"]["action_signatures"][0]["message_event_signature"],
            sig,
        )

        # Misuse cases: non-participant, participant who doesn't list app, owner as sender_id,
        # group without sender_id, self-DM, both listed, business-key wrong sender.
        for cid, sid in [
            (rotated["conversation_id"], "8888"),
            (rotated["conversation_id"], admin.user_id),
            (rotated["conversation_id"], app_owner.user_id),
            (GROUP, None),
            ("5002:5002", None),
        ]:
            with self.assertRaises(chat_xdk.InvalidInputError):
                app_owner.chat.encrypt_message(
                    chat_xdk.EncryptMessageParams(
                        cid,
                        "bad",
                        sender_id=sid,
                        conversation_key=bytes(ckey),
                        conversation_key_version=rotated["conversation_key_version"],
                    )
                )

        app_kc = app_owner.chat.prepare_conversation_key_change(
            chat_xdk.ConversationKeyChangeParams(public_keys=[admin.public_key, member.public_key])
        )
        self.assertEqual(app_kc["conversation_id"], "5001:5002")
        self.assertEqual(len(app_kc["conversation_participant_keys"]), 2)
        self.assertIn(
            "third_party_app_signature",
            app_kc["request_body"]["action_signatures"][0]["message_event_signature"],
        )
        app_recov = app_owner.chat.recover_send(
            chat_xdk.RecoverSendParams(
                rotated["conversation_id"],
                chat_xdk.SendProblem.RECIPIENT_KEY_CHANGED,
            )
        )
        self.assertEqual(app_recov["action"], chat_xdk.SendRecoveryAction.ROTATE_KEY)
        self.assertIn(
            "third_party_app_signature",
            app_recov["key_change"]["request_body"]["action_signatures"][0]["message_event_signature"],
        )

        # All 7 1:1 action prepares sign with third_party_app_signature in connected-app mode.
        for action in [
            app_owner.chat.prepare_message_delete(
                chat_xdk.MessageDeleteParams(rotated["conversation_id"], ["10"], True)
            ),
            app_owner.chat.prepare_message_ttl_change(
                chat_xdk.MessageTtlChangeParams(rotated["conversation_id"], 86_400_000)
            ),
            app_owner.chat.prepare_message_ttl_remove(
                chat_xdk.MessageTtlRemoveParams(rotated["conversation_id"])
            ),
            app_owner.chat.prepare_conversation_mute(
                chat_xdk.ConversationMuteParams(rotated["conversation_id"], True)
            ),
            app_owner.chat.prepare_screen_capture(
                chat_xdk.ScreenCaptureParams(
                    rotated["conversation_id"],
                    chat_xdk.ScreenCaptureChange.BlockingEnabled,
                )
            ),
            app_owner.chat.prepare_conversation_archive(
                chat_xdk.ConversationArchiveParams(rotated["conversation_id"], True)
            ),
            app_owner.chat.prepare_conversation_delete(
                chat_xdk.ConversationDeleteParams(rotated["conversation_id"])
            ),
        ]:
            self.assertEqual(action["rest_conversation_id"], "5001-5002")
            self.assertIn(
                "third_party_app_signature",
                action["action_signatures"][0]["message_event_signature"],
            )

        direct_conv_del = admin.chat.prepare_conversation_delete(
            chat_xdk.ConversationDeleteParams(rotated["conversation_id"])
        )
        self.assertEqual(direct_conv_del["rest_conversation_id"], "5001-5002")
        self.assertNotIn(
            "third_party_app_signature",
            direct_conv_del["action_signatures"][0]["message_event_signature"],
        )

        group_created = app_owner.chat.prepare_group_create(
            chat_xdk.GroupCreateParams(conversation_id=GROUP, member_ids=["5001", "5002"], admin_ids=["5001"])
        )
        self.assertEqual(group_created["conversation_id"], GROUP)
        self.assertEqual(group_created.get("connected_app_conversation_keys", []), [])
        self.assertNotIn("connected_app_conversation_keys", group_created["request_body"])
        self.assertIn(
            "third_party_app_signature",
            group_created["action_signatures"][0]["message_event_signature"],
        )
        group_archive = app_owner.chat.prepare_conversation_archive(
            chat_xdk.ConversationArchiveParams(GROUP, True, sender_id=member.user_id)
        )
        self.assertEqual(group_archive["rest_conversation_id"], GROUP)
        self.assertIn(
            "third_party_app_signature",
            group_archive["action_signatures"][0]["message_event_signature"],
        )
        group_leave = app_owner.chat.prepare_group_leave(
            chat_xdk.GroupLeaveParams(GROUP, sender_id=member.user_id)
        )
        self.assertIn(
            "third_party_app_signature",
            group_leave["action_signatures"][0]["message_event_signature"],
        )

        for unsupported in [
            lambda: app_owner.chat.prepare_message_delete(
                chat_xdk.MessageDeleteParams(GROUP, ["10"], True)
            ),
            lambda: app_owner.chat.prepare_conversation_archive(
                chat_xdk.ConversationArchiveParams(GROUP, True)
            ),
            lambda: app_owner.chat.prepare_conversation_delete(
                chat_xdk.ConversationDeleteParams(GROUP)
            ),
            lambda: app_owner.chat.recover_send(
                chat_xdk.RecoverSendParams(
                    GROUP,
                    chat_xdk.SendProblem.RECIPIENT_KEY_CHANGED,
                )
            ),
        ]:
            with self.assertRaises(chat_xdk.InvalidInputError):
                unsupported()

        # Slim public_keys (without connected_apps) in connected-app mode trigger
        # resolve_public_keys so non-Rust bindings match Rust's enrichment behavior.
        slim_app = _Party("9001")
        slim_app.chat.set_identity(
            chat_xdk.SetIdentityParams(slim_app.user_id, KEY_VERSION, client_app_id="app-1")
        )
        slim_app_entry = {
            "client_app_id": "app-1",
            "owner_id": slim_app.user_id,
            "public_key": slim_app.signing_key["identity_public_key"],
            "public_key_version": KEY_VERSION,
            "signing_public_key": slim_app.signing_key["public_key"],
            "identity_public_key_signature": slim_app.signing_key["identity_public_key_signature"],
        }
        slim_hook_calls: list[list[str]] = []

        def resolve_slim(ids):
            slim_hook_calls.append(list(ids))
            return {
                admin.user_id: [_record(admin)],
                member.user_id: [{**_record(member), "connected_apps": [slim_app_entry]}],
            }

        slim_app.chat.set_resolve_public_keys(resolve_slim)
        slim_kc = slim_app.chat.prepare_conversation_key_change(
            chat_xdk.ConversationKeyChangeParams(
                public_keys=[admin.public_key, member.public_key],
            )
        )
        self.assertEqual(slim_kc["conversation_id"], "5001:5002")
        self.assertEqual(slim_hook_calls, [["5001", "5002"]])
        self.assertIn(
            "third_party_app_signature",
            slim_kc["request_body"]["action_signatures"][0]["message_event_signature"],
        )

        # recover_send(RECIPIENT_KEY_CHANGED) on groups rejects up front with no hook calls or cache mutation.
        isolated = _Party("9009")
        isolated.chat.set_identity(
            chat_xdk.SetIdentityParams(isolated.user_id, KEY_VERSION, client_app_id="app-1")
        )
        pk_hook_calls: list[list[str]] = []
        isolated.chat.set_resolve_public_keys(lambda ids: (pk_hook_calls.append(list(ids)), {})[1])
        isolated.chat.set_cache_keys(False)
        with self.assertRaises(chat_xdk.InvalidInputError):
            isolated.chat.recover_send(
                chat_xdk.RecoverSendParams(
                    GROUP,
                    chat_xdk.SendProblem.RECIPIENT_KEY_CHANGED,
                )
            )
        self.assertEqual(pk_hook_calls, [])

        # Direct-mode slim PublicKeyInputs fetch connected_apps via hook, and
        # recover_send with partial public_keys omitting sender fetches sender via hook.
        direct_alice = _Party("5401")
        direct_bob = _Party("5402")
        direct_alice.chat.set_identity(chat_xdk.SetIdentityParams(direct_alice.user_id, KEY_VERSION))
        direct_alice_rec = {**_record(direct_alice), "connected_apps": [app]}
        direct_bob_rec = _record(direct_bob)
        direct_calls: list[list[str]] = []
        direct_alice.chat.set_resolve_public_keys(
            lambda ids: (
                direct_calls.append(list(ids)),
                {
                    uid: ([direct_alice_rec] if uid == direct_alice.user_id else [direct_bob_rec])
                    for uid in ids
                    if uid in (direct_alice.user_id, direct_bob.user_id)
                },
            )[1]
        )
        direct_slim_kc = direct_alice.chat.prepare_conversation_key_change(
            chat_xdk.ConversationKeyChangeParams(
                [
                    {
                        "user_id": direct_alice.user_id,
                        "identity_public_key": direct_alice.signing_key["identity_public_key"],
                        "public_key_version": KEY_VERSION,
                    },
                    {
                        "user_id": direct_bob.user_id,
                        "identity_public_key": direct_bob.signing_key["identity_public_key"],
                        "public_key_version": KEY_VERSION,
                    },
                ]
            )
        )
        self.assertEqual(direct_calls, [[direct_alice.user_id, direct_bob.user_id]])
        self.assertEqual(len(direct_slim_kc["connected_app_conversation_keys"]), 1)
        self.assertEqual(
            direct_slim_kc["connected_app_conversation_keys"][0]["user_id"], app_owner.user_id
        )

        partial_alice = _Party("5401")
        partial_alice.chat.set_identity(chat_xdk.SetIdentityParams(partial_alice.user_id, KEY_VERSION))
        partial_calls: list[list[str]] = []
        partial_alice.chat.set_resolve_public_keys(
            lambda ids: (
                partial_calls.append(list(ids)),
                {partial_alice.user_id: [direct_alice_rec]} if partial_alice.user_id in ids else {},
            )[1]
        )
        partial_recov = partial_alice.chat.recover_send(
            chat_xdk.RecoverSendParams(
                f"{partial_alice.user_id}:{direct_bob.user_id}",
                chat_xdk.SendProblem.RECIPIENT_KEY_CHANGED,
                public_keys={direct_bob.user_id: [direct_bob_rec]},
            )
        )
        self.assertEqual(partial_calls, [[partial_alice.user_id]])
        self.assertEqual(
            len(partial_recov["key_change"]["connected_app_conversation_keys"]), 1
        )
        self.assertEqual(
            partial_recov["key_change"]["connected_app_conversation_keys"][0]["user_id"],
            app_owner.user_id,
        )

        join_req = admin.chat.prepare_group_join_request(
            chat_xdk.GroupJoinRequestParams(GROUP, token="AbCdEf1234")
        )
        self.assertEqual(join_req["request_body"]["token"], "AbCdEf1234")

        app_owner.chat.add_public_keys({admin.user_id: [{**_record(admin), "connected_apps": [app]}]})
        with self.assertRaises(chat_xdk.InvalidInputError):
            app_owner.chat.encrypt_message(
                chat_xdk.EncryptMessageParams(
                    rotated["conversation_id"],
                    "ambiguous",
                    conversation_key=bytes(ckey),
                    conversation_key_version=rotated["conversation_key_version"],
                )
            )
        disambiguated = app_owner.chat.encrypt_message(
            chat_xdk.EncryptMessageParams(
                rotated["conversation_id"],
                "disambiguated",
                sender_id=member.user_id,
                conversation_key=bytes(ckey),
                conversation_key_version=rotated["conversation_key_version"],
            )
        )
        self.assertEqual(
            admin.chat.decrypt_event(
                chat_xdk.DecryptEventParams(
                    disambiguated.event_b64,
                    {rotated["conversation_key_version"]: bytes(ckey)},
                )
            )["sender_id"],
            member.user_id,
        )

        with self.assertRaises(chat_xdk.InvalidInputError):
            admin.chat.encrypt_message(
                chat_xdk.EncryptMessageParams(
                    "5002:5003",
                    "not my chat",
                    conversation_key=bytes(ckey),
                    conversation_key_version=rotated["conversation_key_version"],
                )
            )


if __name__ == "__main__":
    unittest.main()
