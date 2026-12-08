"""The per-user flow, end to end against the fake X API and fake realm.

Key generation, export, import and matching run in the real SDK.
"""

from __future__ import annotations

import json
import time
import unittest

from chat_xdk import Chat

from xchat_key_setup.pins import PinFile, PinPolicy, PinProvider
from xchat_key_setup.runner import Status, _registration_body
from xchat_key_setup.state import StateError
from xchat_key_setup.x_api import UserCredential

from .support import KeySetupTestCase


class DryRun(KeySetupTestCase):
    def test_a_dry_run_reports_and_changes_nothing(self):
        without = self.api.add_user("1001")
        with_keys = self.api.add_user("1002", with_keys=True)
        before = json.dumps(self.api.records, sort_keys=True)

        results = self.run_setup([without, with_keys], dry_run=True)

        self.assertEqual(results["1001"].status, Status.WOULD_SET_UP)
        self.assertEqual(results["1002"].status, Status.ALREADY_HAS_KEYS)
        self.assertEqual(self.api.count("POST"), 0)
        self.assertEqual(json.dumps(self.api.records, sort_keys=True), before)
        self.assertFalse(self.state_dir.exists())
        self.assertFalse(self.pins_path.exists())
        self.assertEqual(self.realm.setups, [])

    def test_a_dry_run_reports_work_an_earlier_run_left(self):
        user = self.api.add_user("1001")
        self.api.fail("POST", "1001", 429)
        self.run_setup([user])

        results = self.run_setup([user], dry_run=True)

        self.assertEqual(results["1001"].status, Status.WOULD_RESUME)
        self.assertEqual(self.api.count("POST"), 1)
        self.assertTrue(self.key_file("1001").exists())


class SetUp(KeySetupTestCase):
    def test_a_user_without_keys_gets_keys_registered_and_stored_in_juicebox(self):
        user = self.api.add_user("1001")

        results = self.run_setup([user])

        result = results["1001"]
        self.assertEqual(result.status, Status.SET_UP)
        self.assertEqual(result.public_key_version, "1")
        self.assertEqual(result.stored_in, ["juicebox"])
        self.assertFalse(result.local_key_pending)
        self.assertEqual(self.api.count("POST", "1001"), 1)
        self.assertEqual(len(self.api.records["1001"]), 1)
        self.assert_recoverable("1001")

    def test_the_local_private_keys_are_deleted_only_after_the_read_back(self):
        user = self.api.add_user("1001")

        self.run_setup([user])

        self.assertFalse(self.key_file("1001").exists())
        self.assertEqual(self.realm.unlocks, ["1001"])
        record = json.loads((self.state_dir / "1001.json").read_text())
        self.assertEqual(record["status"], "complete")
        self.assertEqual(record["stored_in"], ["juicebox"])

    def test_a_rerun_changes_nothing(self):
        users = [self.api.add_user("1001"), self.api.add_user("1002")]
        self.run_setup(users)
        before = json.dumps(self.api.records, sort_keys=True)
        pins_before = self.pins_path.read_text()

        results = self.run_setup(users)

        self.assertEqual({r.status for r in results.values()}, {Status.ALREADY_HAS_KEYS})
        self.assertEqual(results["1001"].stored_in, ["juicebox"])
        self.assertEqual(self.api.count("POST"), 2)
        self.assertEqual(json.dumps(self.api.records, sort_keys=True), before)
        self.assertEqual(self.realm.setups, ["1001", "1002"])
        self.assertEqual(self.pins_path.read_text(), pins_before)

    def test_a_user_who_has_keys_is_never_registered_again(self):
        user = self.api.add_user("1001", with_keys=True)
        before = json.dumps(self.api.records, sort_keys=True)

        results = self.run_setup([user])

        self.assertEqual(results["1001"].status, Status.ALREADY_HAS_KEYS)
        self.assertEqual(self.api.count("POST"), 0)
        self.assertEqual(json.dumps(self.api.records, sort_keys=True), before)
        self.assertEqual(self.realm.setups, [])
        self.assertFalse(self.pins_path.exists())

    def test_an_oauth1_user_is_set_up_with_a_signed_request(self):
        user = self.api.add_user("1001", oauth1=True)

        results = self.run_setup([user])

        self.assertEqual(results["1001"].status, Status.SET_UP)
        self.assert_recoverable("1001")

    def test_the_result_says_whether_the_account_lists_the_connected_app(self):
        self.api.connected_app_id = "777"
        new = self.api.add_user("1001")
        existing = self.api.add_user("1002", with_keys=True)

        listed = self.run_setup([new, existing], client_app_id="777")
        other = self.run_setup([new, existing], client_app_id="888")
        unasked = self.run_setup([new, existing])

        self.assertEqual(
            [listed["1001"].connected_app_listed, listed["1002"].connected_app_listed], [True, True]
        )
        self.assertEqual(
            [other["1001"].connected_app_listed, other["1002"].connected_app_listed], [False, False]
        )
        self.assertIsNone(unasked["1001"].connected_app_listed)


class Failures(KeySetupTestCase):
    def test_a_juicebox_failure_keeps_the_local_keys_and_a_rerun_finishes_without_registering_again(
        self,
    ):
        user = self.api.add_user("1001")
        self.realm.fail_setup.add("1001")

        first = self.run_setup([user])

        self.assertEqual(first["1001"].status, Status.FAILED)
        self.assertEqual(first["1001"].stage, "store:juicebox")
        self.assertTrue(first["1001"].local_key_pending)
        self.assertTrue(self.key_file("1001").exists())
        self.assertFalse(self.realm.holds("1001"))

        second = self.run_setup([user])

        self.assertEqual(second["1001"].status, Status.SET_UP)
        self.assertEqual(self.api.count("POST", "1001"), 1)
        self.assertEqual(len(self.api.records["1001"]), 1)
        self.assertFalse(self.key_file("1001").exists())
        self.assert_recoverable("1001")

    def test_a_failed_read_back_keeps_the_local_keys(self):
        user = self.api.add_user("1001")
        self.realm.fail_unlock.add("1001")

        first = self.run_setup([user])

        self.assertEqual(first["1001"].stage, "store:juicebox")
        self.assertTrue(self.key_file("1001").exists())

        second = self.run_setup([user])

        self.assertEqual(second["1001"].status, Status.SET_UP)
        self.assertEqual(self.api.count("POST", "1001"), 1)
        self.assertFalse(self.key_file("1001").exists())

    def test_a_read_back_that_returns_another_key_keeps_the_local_keys(self):
        user = self.api.add_user("1001")
        self.realm.corrupt.add("1001")

        results = self.run_setup([user])

        self.assertEqual(results["1001"].status, Status.FAILED)
        self.assertIn("not the registered key", results["1001"].detail)
        self.assertTrue(self.key_file("1001").exists())

    def test_a_pin_rejected_on_read_back_is_not_guessed_again(self):
        class ChangingPins(PinProvider):
            def __init__(self):
                self.calls = 0

            def pin_for(self, user_id):
                self.calls += 1
                return bytearray(f"pin-{self.calls}-for-{user_id}".encode())

        user = self.api.add_user("1001")

        results = self.run_setup(
            [user], connectors=[self.juicebox(ChangingPins(), pin_policy=PinPolicy.SDK)]
        )

        self.assertEqual(results["1001"].status, Status.FAILED)
        self.assertIn("rejected the PIN", results["1001"].detail)
        self.assertEqual(self.realm.unlocks, ["1001"])
        self.assertTrue(self.key_file("1001").exists())

    def test_a_missing_or_unusable_pin_fails_the_user_before_anything_is_registered(self):
        pins = self.tmp / "chosen.csv"
        pins.write_text("user_id,pin\n1002,1234\n1003,2580\n1004,Xk92mf\n")
        users = [self.api.add_user(user_id) for user_id in ("1001", "1002", "1003", "1004")]

        results = self.run_setup(users, connectors=[self.juicebox(PinFile(pins))])

        self.assertEqual(results["1003"].status, Status.SET_UP)
        self.assertEqual(self.api.count("POST"), 1)
        details = {
            "1001": "juicebox: no PIN for user 1001 in chosen.csv",
            "1002": "juicebox: the PIN must not be a sequential run of digits",
            "1004": "juicebox: the PIN must be exactly 4 digits (0-9), "
            "which is what the X apps accept",
        }
        for user_id, detail in details.items():
            with self.subTest(user=user_id):
                self.assertEqual(results[user_id].stage, "prepare")
                self.assertEqual(results[user_id].detail, detail)
                self.assertFalse(self.key_file(user_id).exists())

    def test_one_users_failure_does_not_stop_the_others(self):
        users = [self.api.add_user(user_id) for user_id in ("1001", "1002", "1003")]
        self.api.fail("GET", "1001", 503, times=3)
        self.realm.fail_setup.add("1002")

        results = self.run_setup(users)

        self.assertEqual(
            [results[u].status for u in ("1001", "1002", "1003")],
            [Status.FAILED, Status.FAILED, Status.SET_UP],
        )
        self.assertEqual(
            [results["1001"].stage, results["1002"].stage], ["lookup", "store:juicebox"]
        )

    def test_an_unexpected_error_is_reported_for_that_user_only(self):
        class Broken(PinProvider):
            def pin_for(self, user_id):
                if user_id == "1001":
                    raise RuntimeError("boom")
                return bytearray(b"2580")

        users = [self.api.add_user("1001"), self.api.add_user("1002")]

        results = self.run_setup(users, connectors=[self.juicebox(Broken())])

        self.assertEqual(results["1001"].status, Status.FAILED)
        self.assertEqual(results["1001"].detail, "unexpected RuntimeError")
        self.assertEqual(results["1002"].status, Status.SET_UP)


class Lookup(KeySetupTestCase):
    """A lookup that fails must never read as "this user has no keys"."""

    def assert_untouched(self, user_id):
        self.assertEqual(self.api.count("POST"), 0)
        self.assertFalse(self.key_file(user_id).exists())
        self.assertEqual(self.realm.setups, [])

    def test_a_server_error_on_lookup_is_a_failure(self):
        user = self.api.add_user("1001")
        self.api.fail("GET", "1001", 503, times=3)

        results = self.run_setup([user])

        self.assertEqual((results["1001"].status, results["1001"].stage), (Status.FAILED, "lookup"))
        self.assertIn("HTTP 503", results["1001"].detail)
        self.assert_untouched("1001")

    def test_a_rejected_token_is_a_failure(self):
        self.api.add_user("1001")
        stranger = self.api.add_user("1002")
        wrong_user = UserCredential("1001", access_token=stranger.access_token)

        results = self.run_setup([wrong_user])

        self.assertEqual((results["1001"].status, results["1001"].stage), (Status.FAILED, "lookup"))
        self.assertIn("HTTP 401", results["1001"].detail)
        self.assert_untouched("1001")

    def test_a_200_that_carries_errors_and_no_records_is_a_failure(self):
        user = self.api.add_user("1001")
        self.api.fail(
            "GET",
            "1001",
            200,
            body={"errors": [{"title": "Service Unavailable", "detail": "try later"}]},
        )

        results = self.run_setup([user])

        self.assertEqual((results["1001"].status, results["1001"].stage), (Status.FAILED, "lookup"))
        self.assert_untouched("1001")

    def test_a_transient_lookup_error_is_retried(self):
        user = self.api.add_user("1001")
        self.api.fail("GET", "1001", 502, times=2)

        results = self.run_setup([user])

        self.assertEqual(results["1001"].status, Status.SET_UP)


class Registration(KeySetupTestCase):
    def test_a_rate_limited_registration_keeps_the_keys_and_a_rerun_sends_the_same_ones(self):
        user = self.api.add_user("1001")
        reset = int(time.time()) + 3600
        self.api.fail(
            "POST",
            "1001",
            429,
            headers={"x-rate-limit-reset": str(reset), "x-rate-limit-remaining": "0"},
        )

        first = self.run_setup([user])

        self.assertEqual(first["1001"].status, Status.RATE_LIMITED)
        self.assertTrue(first["1001"].local_key_pending)
        self.assertEqual(self.api.records["1001"], [])
        saved = json.loads((self.state_dir / "1001.json").read_text())["registration"]
        key_before = self.key_file("1001").read_bytes()

        second = self.run_setup([user])

        self.assertEqual(second["1001"].status, Status.SET_UP)
        self.assertEqual(self.api.count("POST", "1001"), 2)
        self.assertEqual(self.api.registrations, [("1001", saved)])
        self.assertEqual(
            self.api.records["1001"][0]["public_key"], saved["public_key"]["public_key"]
        )
        self.assertNotEqual(key_before, b"")
        self.assert_recoverable("1001")

    def test_a_registration_whose_response_was_lost_is_found_by_reading_the_account(self):
        user = self.api.add_user("1001")
        self.api.fail("POST", "1001", 500, apply=True)

        results = self.run_setup([user])

        self.assertEqual(results["1001"].status, Status.SET_UP)
        self.assertEqual(self.api.count("POST", "1001"), 1)
        self.assert_recoverable("1001")

    def test_a_lost_response_and_a_failed_confirmation_resume_without_registering_again(self):
        user = self.api.add_user("1001")
        self.api.fail("POST", "1001", 500, apply=True)
        # The first GET is the lookup; the confirmation's reads all fail.
        self.api.fail("GET", "1001", 200, body={"data": []})
        self.api.fail("GET", "1001", 503, times=3)

        first = self.run_setup([user])

        self.assertEqual((first["1001"].status, first["1001"].stage), (Status.FAILED, "confirm"))
        self.assertTrue(self.key_file("1001").exists())

        second = self.run_setup([user])

        self.assertEqual(second["1001"].status, Status.SET_UP)
        self.assertEqual(self.api.count("POST", "1001"), 1)
        self.assertEqual(len(self.api.records["1001"]), 1)
        self.assert_recoverable("1001")

    def test_a_registration_that_failed_on_the_server_is_sent_once_per_run(self):
        user = self.api.add_user("1001")
        self.api.fail("POST", "1001", 500)

        first = self.run_setup([user])

        self.assertEqual((first["1001"].status, first["1001"].stage), (Status.FAILED, "confirm"))
        self.assertEqual(self.api.count("POST", "1001"), 1)
        self.assertTrue(self.key_file("1001").exists())

        second = self.run_setup([user])

        self.assertEqual(second["1001"].status, Status.SET_UP)
        self.assertEqual(self.api.count("POST", "1001"), 2)
        self.assertEqual(len(self.api.records["1001"]), 1)

    def test_a_rejected_registration_is_reported_and_not_retried(self):
        user = self.api.add_user("1001")
        self.api.fail("POST", "1001", 403, body={"title": "Forbidden", "detail": "not permitted"})

        results = self.run_setup([user])

        self.assertEqual(
            (results["1001"].status, results["1001"].stage), (Status.FAILED, "register")
        )
        self.assertIn("Forbidden: not permitted", results["1001"].detail)
        self.assertEqual(self.api.count("POST", "1001"), 1)
        self.assertEqual(self.realm.setups, [])

    def test_the_run_stops_when_registration_is_rate_limited_for_users_in_a_row(self):
        users = [self.api.add_user(str(1001 + n)) for n in range(5)]
        for user in users[:3]:
            self.api.fail("POST", user.user_id, 429)

        results = self.run_setup(users, stop_after_rate_limits=3)

        self.assertEqual(
            [results[u.user_id].status for u in users],
            [Status.RATE_LIMITED] * 3 + [Status.NOT_PROCESSED] * 2,
        )
        self.assertEqual(self.api.count("GET", "1004"), 0)
        self.assertEqual(self.api.count("GET", "1005"), 0)

    def test_a_single_rate_limit_does_not_stop_the_run(self):
        users = [self.api.add_user(str(1001 + n)) for n in range(3)]
        self.api.fail("POST", "1001", 429)

        results = self.run_setup(users, stop_after_rate_limits=2)

        self.assertEqual(
            [results[u.user_id].status for u in users],
            [Status.RATE_LIMITED, Status.SET_UP, Status.SET_UP],
        )


class LocalState(KeySetupTestCase):
    def pending_key(self, user_id):
        chat = Chat()
        registration = _registration_body(chat)
        self.state.save_pending(user_id, bytes(chat.export_keys()), registration)

    def test_a_pending_local_key_on_an_account_with_other_keys_is_a_conflict(self):
        user = self.api.add_user("1001", with_keys=True)
        self.pending_key("1001")
        before = json.dumps(self.api.records, sort_keys=True)

        results = self.run_setup([user])

        self.assertEqual(results["1001"].status, Status.CONFLICT)
        self.assertEqual(self.api.count("POST"), 0)
        self.assertEqual(json.dumps(self.api.records, sort_keys=True), before)
        self.assertTrue(self.key_file("1001").exists())
        self.assertEqual(self.realm.setups, [])

    def test_a_key_file_that_was_never_registered_is_replaced(self):
        user = self.api.add_user("1001")
        self.state.prepare()
        chat = Chat()
        chat.generate_keypairs()
        orphan = bytes(chat.export_keys())
        self.state.save_pending("1001", orphan, {})
        (self.state_dir / "1001.json").unlink()

        results = self.run_setup([user])

        self.assertEqual(results["1001"].status, Status.SET_UP)
        self.assertEqual(self.api.count("POST", "1001"), 1)
        self.assertNotEqual(self.realm.stored["realm-token-1001"][1], orphan)
        self.assert_recoverable("1001")

    def test_an_unreadable_key_file_fails_the_user_and_is_left_in_place(self):
        user = self.api.add_user("1001")
        self.pending_key("1001")
        self.key_file("1001").write_text("not base64!\n")

        results = self.run_setup([user])

        self.assertEqual(results["1001"].status, Status.FAILED)
        self.assertEqual(self.api.count("POST"), 0)
        self.assertTrue(self.key_file("1001").exists())

    def test_two_runs_cannot_use_one_state_directory_at_once(self):
        user = self.api.add_user("1001")

        with self.state.lock():
            with self.assertRaises(StateError):
                self.run_setup([user])

        self.assertEqual(self.api.count("GET"), 0)


if __name__ == "__main__":
    unittest.main()
