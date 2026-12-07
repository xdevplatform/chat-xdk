"""The files the tool reads and writes: the users file, PINs, and the state
directory."""

from __future__ import annotations

import shutil
import stat
import tempfile
import unittest
from pathlib import Path

from xchat_key_setup.pins import GeneratedPins, PinError, PinFile, check_pin_strength
from xchat_key_setup.state import StateStore
from xchat_key_setup.users import UserFileError, load_users


class TempDirTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="xchat-key-setup-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def write(self, name, text):
        path = self.tmp / name
        path.write_text(text)
        return path


class UsersFile(TempDirTestCase):
    def test_csv_with_either_kind_of_token(self):
        path = self.write(
            "users.csv",
            "user_id,access_token,oauth_token,oauth_token_secret\n"
            "1001,bearer-token-a,,\n"
            "1002,,oauth-token-b,oauth-secret-b\n",
        )

        users = load_users(path)

        self.assertEqual([u.user_id for u in users], ["1001", "1002"])
        self.assertEqual(users[0].access_token, "bearer-token-a")
        self.assertFalse(users[0].uses_oauth1)
        self.assertEqual(
            (users[1].oauth_token, users[1].oauth_token_secret), ("oauth-token-b", "oauth-secret-b")
        )
        self.assertTrue(users[1].uses_oauth1)

    def test_json_lines(self):
        path = self.write(
            "users.jsonl",
            '{"user_id": "1001", "access_token": "bearer-token-a"}\n'
            "\n"
            '{"user_id": 1002, "oauth_token": "oauth-token-b",'
            ' "oauth_token_secret": "oauth-secret-b"}\n',
        )

        users = load_users(path)

        self.assertEqual([u.user_id for u in users], ["1001", "1002"])

    def test_bad_rows_are_refused_without_echoing_a_token(self):
        cases = {
            "no token": "user_id,access_token\n1001,\n",
            "both kinds of token": (
                "user_id,access_token,oauth_token,oauth_token_secret\n"
                "1001,secret-token-value,secret-token-value,secret-token-value\n"
            ),
            "half an OAuth 1.0a token": "user_id,oauth_token\n1001,secret-token-value\n",
            "a user listed twice": (
                "user_id,access_token\n1001,secret-token-value\n1001,secret-token-value\n"
            ),
            "a handle instead of an id": "user_id,access_token\nsomeone,secret-token-value\n",
            "no user_id column": "id,access_token\n1001,secret-token-value\n",
            "no users": "user_id,access_token\n",
        }
        for name, text in cases.items():
            with self.subTest(name), self.assertRaises(UserFileError) as raised:
                load_users(self.write("users.csv", text))
            self.assertNotIn("secret-token-value", str(raised.exception))

    def test_bad_json_lines_name_the_line(self):
        path = self.write("users.jsonl", '{"user_id": "1001", "access_token": "t"}\nnot json\n')

        with self.assertRaises(UserFileError) as raised:
            load_users(path)

        self.assertIn("line 2", str(raised.exception))


class Pins(TempDirTestCase):
    def test_strength_rules_match_the_sdk(self):
        for weak in (b"", b"123", b"0000", b"aaaa", b"1234", b"4321", b"34567", b"987654"):
            with self.subTest(pin=weak), self.assertRaises(PinError):
                check_pin_strength(weak)
        for fine in (b"1357", b"1235", b"0001", b"abcd", b"Xk92mf", b"1223"):
            with self.subTest(pin=fine):
                check_pin_strength(fine)

    def test_a_generated_pin_is_written_before_it_is_returned_and_stays_the_same(self):
        path = self.tmp / "handoff" / "pins.csv"

        first = GeneratedPins(path).pin_for("1001")
        on_file = dict(line.split(",") for line in path.read_text().splitlines()[1:])
        again = GeneratedPins(path).pin_for("1001")

        self.assertEqual(on_file, {"1001": first.decode()})
        self.assertEqual(again, first)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_generated_pins_are_strong_digits_of_the_asked_length(self):
        pins = GeneratedPins(self.tmp / "pins.csv", length=6)

        for user in range(200):
            pin = pins.pin_for(str(user))
            self.assertRegex(pin.decode(), r"^\d{6}$")
            check_pin_strength(pin)

    def test_a_generated_pin_cannot_be_shorter_than_four(self):
        with self.assertRaises(PinError):
            GeneratedPins(self.tmp / "pins.csv", length=3)

    def test_a_pin_file_gives_each_users_pin(self):
        path = self.write("pins.csv", "user_id,pin\n1001,Xk92mf\n1002,\n")
        pins = PinFile(path)

        self.assertEqual(pins.pin_for("1001"), bytearray(b"Xk92mf"))
        for missing in ("1002", "1003"):
            with self.subTest(user=missing), self.assertRaises(PinError) as raised:
                pins.pin_for(missing)
            self.assertNotIn("Xk92mf", str(raised.exception))

    def test_a_pin_file_needs_its_header(self):
        with self.assertRaises(PinError):
            PinFile(self.write("pins.csv", "1001,Xk92mf\n"))


class State(TempDirTestCase):
    def setUp(self):
        super().setUp()
        self.state = StateStore(self.tmp / "state")
        self.private_keys = bytes(range(64))
        self.registration = {"public_key": {"public_key": "cHVibGlj"}}

    def test_pending_keys_are_private_files_in_a_private_directory(self):
        self.state.save_pending("1001", self.private_keys, self.registration)

        self.assertEqual(stat.S_IMODE(self.state.root.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.state.key_path("1001").stat().st_mode), 0o600)
        self.assertEqual(bytes(self.state.read_key("1001")), self.private_keys)
        self.assertEqual(self.state.load("1001").registration, self.registration)
        self.assertEqual(self.state.pending_key_users(), ["1001"])

    def test_the_progress_file_holds_no_private_key(self):
        self.state.save_pending("1001", self.private_keys, self.registration)

        record = (self.state.root / "1001.json").read_text()

        self.assertNotIn(self.state.key_path("1001").read_text().strip(), record)

    def test_completing_a_user_deletes_the_key_file(self):
        self.state.save_pending("1001", self.private_keys, self.registration)
        self.state.mark_registered("1001", "3")

        self.state.complete("1001", "3", ["juicebox"])

        self.assertFalse(self.state.has_key("1001"))
        self.assertEqual(self.state.pending_key_users(), [])
        loaded = self.state.load("1001")
        self.assertEqual(
            (loaded.status, loaded.public_key_version, loaded.stored_in),
            ("complete", "3", ["juicebox"]),
        )
        self.assertEqual(sorted(p.name for p in self.state.root.iterdir()), ["1001.json"])

    def test_a_user_never_seen_has_no_state(self):
        self.assertIsNone(self.state.load("1001"))
        self.assertFalse(self.state.has_key("1001"))
        self.assertEqual(self.state.pending_key_users(), [])


if __name__ == "__main__":
    unittest.main()
