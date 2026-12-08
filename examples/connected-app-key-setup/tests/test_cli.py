"""The command line: modes, PIN sources, exit codes, the report, and that no
output ever carries a private key, a PIN or a token."""

from __future__ import annotations

import contextlib
import io
import json
import os
import stat
import unittest
from unittest import mock

import chat_xdk

from xchat_key_setup import cli

from .fakes import CONSUMER_KEY, CONSUMER_SECRET
from .support import KeySetupTestCase


def pins_by_user(user_id):
    """A partner's PIN resolver, named on the command line below."""
    return {"1001": "2580", "1002": "1357"}.get(user_id)


class CliTestCase(KeySetupTestCase):
    def write_users(self, users):
        path = self.tmp / "users.csv"
        lines = ["user_id,access_token,oauth_token,oauth_token_secret"]
        for user in users:
            lines.append(
                ",".join(
                    [
                        user.user_id,
                        user.access_token or "",
                        user.oauth_token or "",
                        user.oauth_token_secret or "",
                    ]
                )
            )
        path.write_text("\n".join(lines) + "\n")
        return path

    def run_cli(self, users, *extra, mode="--confirm", default_pin=None, typed=None):
        """Run the CLI; return its exit code and everything it wrote to
        stderr and stdout. ``default_pin`` goes in the environment. ``typed``
        is what a person answers at the terminal's PIN prompts; without it
        there is no terminal."""
        argv = [
            "--users",
            str(self.write_users(users)),
            "--state-dir",
            str(self.state_dir),
            "--api-base-url",
            self.api.base_url,
            "--juicebox-min-interval",
            "0",
            *([mode] if mode else []),
            *extra,
        ]
        output = io.StringIO()
        environment = {
            "X_CONSUMER_KEY": CONSUMER_KEY,
            "X_CONSUMER_SECRET": CONSUMER_SECRET,
            cli.DEFAULT_PIN_ENV: default_pin or "",
        }
        terminal = mock.Mock(isatty=mock.Mock(return_value=typed is not None))
        with (
            contextlib.redirect_stderr(output),
            contextlib.redirect_stdout(output),
            mock.patch.dict(os.environ, environment),
            mock.patch.object(cli.sys, "stdin", terminal),
            mock.patch.object(cli.getpass, "getpass", side_effect=list(typed or [])),
        ):
            code = cli.main(argv, chat_factory=self.chat_factory)
        return code, output.getvalue()

    def handoff_rows(self):
        """The handoff file: user id to (PIN, source)."""
        rows = [row.split(",") for row in (self.state_dir / "pins.csv").read_text().splitlines()]
        self.assertEqual(rows[0], ["user_id", "pin", "source"])
        return {user_id: (pin, source) for user_id, pin, source in rows[1:]}


class Modes(CliTestCase):
    def test_a_run_needs_dry_run_or_confirm(self):
        user = self.api.add_user("1001")

        with self.assertRaises(SystemExit) as raised:
            self.run_cli([user], mode=None)

        self.assertEqual(raised.exception.code, 2)
        self.assertEqual(self.api.count("GET"), 0)

    def test_dry_run_then_confirm_then_rerun(self):
        users = [self.api.add_user("1001"), self.api.add_user("1002", with_keys=True)]
        report = self.tmp / "report.json"

        dry_code, dry_log = self.run_cli(users, "--report", str(report), mode="--dry-run")

        self.assertEqual(dry_code, 0)
        self.assertIn("user 1001: dry run, would_set_up", dry_log)
        self.assertEqual(self.api.count("POST"), 0)
        self.assertFalse(self.state_dir.exists())
        self.assertTrue(json.loads(report.read_text())["dry_run"])

        code, log = self.run_cli(users, "--report", str(report))

        self.assertEqual(code, 0)
        self.assertIn("user 1001: set up (version 1, stored in juicebox)", log)
        self.assertIn("user 1002: already has public keys", log)
        written = json.loads(report.read_text())
        self.assertEqual(written["summary"], {"already_has_keys": 1, "set_up": 1})
        self.assertEqual(
            [(u["user_id"], u["status"]) for u in written["users"]],
            [("1001", "set_up"), ("1002", "already_has_keys")],
        )

        again_code, again_log = self.run_cli(users)

        self.assertEqual(again_code, 0)
        self.assertIn(
            "user 1001: already has public keys (version 1, set up by an earlier run)", again_log
        )
        self.assertEqual(self.api.count("POST"), 1)

    def test_generated_pins_are_handed_off_in_a_private_file(self):
        users = [self.api.add_user("1001"), self.api.add_user("1002", with_keys=True)]

        _, log = self.run_cli(users)

        handoff = self.state_dir / "pins.csv"
        self.assertEqual(stat.S_IMODE(handoff.stat().st_mode), 0o600)
        rows = self.handoff_rows()
        self.assertEqual(list(rows), ["1001"])
        pin, source = rows["1001"]
        self.assertEqual(source, "random")
        self.assertRegex(pin, r"^\d{4}$")
        self.assertEqual(self.realm.pin("1001"), pin.encode())
        self.assertIn(str(handoff), log)

    def test_connectors_named_on_the_command_line(self):
        user = self.api.add_user("1001")
        keys = self.tmp / "keys"

        code, _ = self.run_cli(
            [user], "--connector", "juicebox", "--connector", f"directory:{keys}"
        )

        self.assertEqual(code, 0)
        self.assertTrue(self.realm.holds("1001"))
        self.assertTrue((keys / "1001.1.key").exists())

    def test_the_exit_code_is_1_when_a_user_needs_attention(self):
        users = [self.api.add_user("1001"), self.api.add_user("1002")]
        self.realm.fail_setup.add("1001")

        code, log = self.run_cli(users)

        self.assertEqual(code, 1)
        self.assertIn("user 1001: failed at store:juicebox", log)
        self.assertIn("rerun to continue", log)
        self.assertIn("1 users have private keys waiting", log)
        self.assertIn("user 1002: set up", log)

    def test_configuration_errors_exit_2_before_any_request(self):
        user = self.api.add_user("1001")
        oauth1_user = self.api.add_user("1002", oauth1=True)
        cases = {
            "an unknown connector": ([user], ["--connector", "vault"], {}),
            "a missing PIN file": ([user], ["--pins-file", str(self.tmp / "missing.csv")], {}),
            "a plain http API URL": ([user], ["--api-base-url", "http://api.example.com"], {}),
            "OAuth 1.0a tokens without consumer credentials": (
                [oauth1_user],
                [],
                {"X_CONSUMER_KEY": "", "X_CONSUMER_SECRET": ""},
            ),
        }
        for name, (users, extra, environment) in cases.items():
            with self.subTest(name), mock.patch.dict(os.environ, environment):
                argv = [
                    "--users",
                    str(self.write_users(users)),
                    "--state-dir",
                    str(self.state_dir),
                    "--api-base-url",
                    self.api.base_url,
                    "--confirm",
                    *extra,
                ]
                with contextlib.redirect_stderr(io.StringIO()):
                    code = cli.main(argv, chat_factory=self.chat_factory)
                self.assertEqual(code, 2)
        self.assertEqual(self.api.calls, [])

    def test_an_sdk_older_than_0_8_0_is_refused(self):
        user = self.api.add_user("1001")

        with mock.patch.object(chat_xdk, "__version__", "0.7.3"):
            code, log = self.run_cli([user])

        self.assertEqual(code, 2)
        self.assertIn("0.8.0 or later", log)
        self.assertEqual(self.api.calls, [])


class PinSources(CliTestCase):
    def test_one_default_pin_for_every_user(self):
        users = [
            self.api.add_user("1001"),
            self.api.add_user("1002"),
            self.api.add_user("1003", with_keys=True),
        ]

        code, log = self.run_cli(users, "--default-pin", default_pin="2580")

        self.assertEqual(code, 0)
        self.assertEqual(self.realm.pin("1001"), b"2580")
        self.assertEqual(self.realm.pin("1002"), b"2580")
        self.assertFalse(self.realm.holds("1003"))
        self.assertIn("one default PIN protects every account this run sets up", log)
        self.assertNotIn("2580", log)
        self.assertFalse((self.state_dir / "pins.csv").exists())

    def test_the_default_pin_is_asked_for_twice_at_a_terminal(self):
        user = self.api.add_user("1001")

        code, log = self.run_cli([user], "--default-pin", typed=["2580", "2580"])

        self.assertEqual(code, 0)
        self.assertEqual(self.realm.pin("1001"), b"2580")
        self.assertNotIn("2580", log)

    def test_a_default_pin_that_was_not_given_stops_the_run(self):
        user = self.api.add_user("1001")
        cases = {
            "typed two ways": (["2580", "2508"], "the two PINs you typed are not the same"),
            "nothing typed": (["", ""], "the default PIN is empty"),
            "no terminal": (None, "--default-pin needs the PIN in the XCHAT_DEFAULT_PIN"),
        }
        for name, (typed, message) in cases.items():
            with self.subTest(name):
                code, log = self.run_cli([user], "--default-pin", typed=typed)

                self.assertEqual(code, 2)
                self.assertIn(message, log)
        self.assertEqual(self.api.calls, [])

    def test_an_unusable_default_pin_stops_the_run_before_any_request(self):
        user = self.api.add_user("1001")
        reasons = {
            "1234": "the PIN must not be a sequential run of digits",
            "7777": "the PIN must not be a single repeated character",
            "975": "the PIN must be exactly 4 digits (0-9), which is what the X apps accept",
            "135790": "the PIN must be exactly 4 digits (0-9), which is what the X apps accept",
        }
        for pin, reason in reasons.items():
            for mode in ("--dry-run", "--confirm"):
                with self.subTest(pin=pin, mode=mode):
                    code, log = self.run_cli([user], "--default-pin", mode=mode, default_pin=pin)

                    self.assertEqual(code, 2)
                    self.assertIn(f"the default PIN cannot be used: {reason}", log)
        self.assertEqual(self.api.calls, [])
        self.assertFalse(self.state_dir.exists())

    def test_a_pin_for_each_user_from_a_csv_file(self):
        users = [self.api.add_user("1001"), self.api.add_user("1002")]
        pins = self.tmp / "chosen.csv"
        pins.write_text("user_id,pin\n1001,2580\n1002,0042\n")

        code, _ = self.run_cli(users, "--pins-file", str(pins))

        self.assertEqual(code, 0)
        self.assertEqual(self.realm.pin("1001"), b"2580")
        self.assertEqual(self.realm.pin("1002"), b"0042")
        self.assertFalse((self.state_dir / "pins.csv").exists())

    def test_the_users_file_can_carry_the_pins(self):
        users = [self.api.add_user("1001"), self.api.add_user("1002")]
        users_file = self.tmp / "users-and-pins.csv"
        users_file.write_text(
            "user_id,access_token,pin\n"
            f"1001,{users[0].access_token},2580\n"
            f"1002,{users[1].access_token},0042\n"
        )

        with mock.patch.object(self, "write_users", return_value=users_file):
            code, _ = self.run_cli(users, "--pins-file", str(users_file))

        self.assertEqual(code, 0)
        self.assertEqual(self.realm.pin("1001"), b"2580")
        self.assertEqual(self.realm.pin("1002"), b"0042")

    def test_a_pin_for_each_user_from_a_json_map(self):
        users = [self.api.add_user("1001"), self.api.add_user("1002")]
        pins = self.tmp / "chosen.json"
        pins.write_text(json.dumps({"1001": "2580", "1002": "0042"}))

        code, _ = self.run_cli(users, "--pins-file", str(pins))

        self.assertEqual(code, 0)
        self.assertEqual(self.realm.pin("1001"), b"2580")
        self.assertEqual(self.realm.pin("1002"), b"0042")

    def test_every_unusable_pin_in_a_file_is_reported_before_any_request(self):
        users = [
            self.api.add_user("1001"),
            self.api.add_user("1002"),
            self.api.add_user("1003"),
            self.api.add_user("1004", with_keys=True),
        ]
        pins = self.tmp / "chosen.csv"
        pins.write_text("user_id,pin\n1001,2580\n1002,5432\n1003,24680\n1004,7777\n")

        for mode in ("--dry-run", "--confirm"):
            with self.subTest(mode=mode):
                code, log = self.run_cli(users, "--pins-file", str(pins), mode=mode)

                self.assertEqual(code, 2)
                self.assertIn("user 1002: the PIN must not be a sequential run of digits", log)
                self.assertIn("user 1003: the PIN must be exactly 4 digits (0-9)", log)
                self.assertIn("user 1004: the PIN must not be a single repeated character", log)
                self.assertNotIn("user 1001", log)
                self.assertIn("3 of 4 users have a PIN that cannot be used. Nothing was", log)
                for pin in ("5432", "24680", "7777"):
                    self.assertNotIn(pin, log)
        self.assertEqual(self.api.calls, [])
        self.assertFalse(self.state_dir.exists())

    def test_a_user_with_no_pin_is_named_first_and_skipped_only_if_it_needs_keys(self):
        users = [
            self.api.add_user("1001"),
            self.api.add_user("1002"),
            self.api.add_user("1003", with_keys=True),
        ]
        pins = self.tmp / "chosen.csv"
        pins.write_text("user_id,pin\n1001,2580\n")

        code, log = self.run_cli(users, "--pins-file", str(pins))

        self.assertEqual(code, 1)
        self.assertIn("no PIN for 2 of 3 users", log)
        self.assertIn(": 1002, 1003", log)
        self.assertLess(log.index("no PIN for 2 of 3 users"), log.index("user 1001:"))
        self.assertIn("user 1001: set up", log)
        self.assertIn("user 1002: failed at prepare: juicebox: no PIN for user 1002", log)
        self.assertIn("user 1003: already has public keys", log)
        self.assertEqual(self.api.count("POST"), 1)

    def test_a_pin_for_each_user_from_a_resolver(self):
        users = [self.api.add_user("1001"), self.api.add_user("1002"), self.api.add_user("1003")]

        code, log = self.run_cli(users, "--pin-resolver", "tests.test_cli:pins_by_user")

        self.assertEqual(code, 1)
        self.assertEqual(self.realm.pin("1001"), b"2580")
        self.assertEqual(self.realm.pin("1002"), b"1357")
        self.assertIn("no PIN for 1 of 3 users", log)
        self.assertIn("user 1003: failed at prepare", log)

    def test_pins_from_user_ids(self):
        last_four, earlier, hashed = "1865432109876542580", "1000006789", "1111"
        users = [
            self.api.add_user(last_four),
            self.api.add_user(earlier),
            self.api.add_user(hashed),
            self.api.add_user("5001", with_keys=True),
        ]

        dry_code, dry_log = self.run_cli(users, "--pin-from-user-id", mode="--dry-run")

        self.assertEqual(dry_code, 0)
        self.assertIn("PINs derived from user ids are guessable", dry_log)
        self.assertFalse(self.state_dir.exists())

        code, log = self.run_cli(users, "--pin-from-user-id")

        self.assertEqual(code, 0)
        self.assertEqual(self.realm.pin(last_four), b"2580")
        self.assertEqual(self.realm.pin(earlier), b"0678")
        self.assertEqual(self.realm.pin(hashed), b"9349")
        self.assertEqual(
            self.handoff_rows(),
            {
                last_four: ("2580", "last-four"),
                earlier: ("0678", "earlier-digits"),
                hashed: ("9349", "hashed"),
            },
        )
        self.assertIn("PINs derived from user ids are guessable", log)
        for user_id in (earlier, hashed):
            self.assertIn(
                f"user {user_id}: the last four digits of the id are not a usable PIN", log
            )
        self.assertNotIn(f"user {last_four}: the last four digits", log)
        self.assertIn("the last four digits for 2 users, a fallback for 2", log)
        self.assertIn(f"the PINs are in {self.state_dir / 'pins.csv'}", log)
        for pin in ("0678", "9349"):
            self.assertNotIn(pin, log.replace(earlier, ""))

    def test_only_one_pin_source_can_be_chosen(self):
        user = self.api.add_user("1001")
        pins = self.tmp / "chosen.csv"
        pins.write_text("user_id,pin\n1001,2580\n")
        pairs = [
            ["--default-pin", "--pin-from-user-id"],
            ["--default-pin", "--pins-file", str(pins)],
            ["--pins-file", str(pins), "--pin-resolver", "tests.test_cli:pins_by_user"],
            ["--pin-from-user-id", "--pin-resolver", "tests.test_cli:pins_by_user"],
        ]
        for pair in pairs:
            with self.subTest(options=pair[::2]), self.assertRaises(SystemExit) as raised:
                self.run_cli([user], *pair, default_pin="2580")
            self.assertEqual(raised.exception.code, 2)
        self.assertEqual(self.api.calls, [])

    def test_a_pin_source_needs_the_juicebox_connector(self):
        user = self.api.add_user("1001")

        code, log = self.run_cli(
            [user], "--connector", f"directory:{self.tmp / 'keys'}", "--pin-from-user-id"
        )

        self.assertEqual(code, 2)
        self.assertIn("only the juicebox connector uses PINs", log)
        self.assertEqual(self.api.calls, [])

    def test_the_sdk_policy_allows_pins_the_x_apps_do_not_take(self):
        users = [self.api.add_user("1001"), self.api.add_user("1002")]
        pins = self.tmp / "chosen.csv"
        pins.write_text("user_id,pin\n1001,Xk92mf\n1002,135790\n")

        refused, _ = self.run_cli(users, "--pins-file", str(pins))
        code, _ = self.run_cli(users, "--pins-file", str(pins), "--pin-policy", "sdk")

        self.assertEqual((refused, code), (2, 0))
        self.assertEqual(self.realm.pin("1001"), b"Xk92mf")
        self.assertEqual(self.realm.pin("1002"), b"135790")

    def test_a_random_pin_of_another_length_needs_the_sdk_policy(self):
        user = self.api.add_user("1001")

        refused, log = self.run_cli([user], "--pin-length", "6")
        code, _ = self.run_cli([user], "--pin-length", "6", "--pin-policy", "sdk")

        self.assertEqual((refused, code), (2, 0))
        self.assertIn("--pin-length 6 needs --pin-policy sdk", log)
        self.assertRegex(self.realm.pin("1001").decode(), r"^\d{6}$")


class NoSecretsInOutput(CliTestCase):
    def test_logs_report_and_state_carry_no_private_key_pin_or_token(self):
        users = [
            self.api.add_user("1001"),
            self.api.add_user("1002", oauth1=True),
            self.api.add_user("1003"),
            self.api.add_user("1004"),
            self.api.add_user("1005", with_keys=True),
        ]
        pins = {u.user_id: f"Zq7-pin-{u.user_id}-Wx" for u in users}
        pins_file = self.tmp / "chosen-pins.csv"
        pins_file.write_text("user_id,pin\n" + "".join(f"{u},{p}\n" for u, p in pins.items()))
        report = self.tmp / "report.json"
        # Every kind of failure is logged, as well as the successes.
        self.realm.fail_setup.add("1003")
        self.api.fail("POST", "1004", 429)

        options = ["--pins-file", str(pins_file), "--pin-policy", "sdk", "--verbose"]
        code, log = self.run_cli(users, *options, "--report", str(report))
        self.assertEqual(code, 1)
        _, rerun_log = self.run_cli(users, *options, "--report", str(report))

        self.assertEqual(
            sorted(self.realm.stored), [f"realm-token-{n}" for n in (1001, 1002, 1003, 1004)]
        )
        secrets = self.secret_strings(users) + list(pins.values()) + [CONSUMER_SECRET]
        self.assertEqual(len(secrets), 6 + 8 + 5 + 1)
        written = {
            "the log": log + rerun_log,
            "the report": report.read_text(),
            **{
                f"state file {path.name}": path.read_text()
                for path in self.state_dir.glob("*.json")
            },
        }
        for where, text in written.items():
            for secret in secrets:
                self.assertNotIn(secret, text, f"a secret is in {where}")

    def test_a_default_pin_is_in_no_output(self):
        users = [self.api.add_user("1001"), self.api.add_user("1002")]
        pin = "Zq7-default-pin-Wx"
        report = self.tmp / "report.json"
        self.realm.fail_setup.add("1002")

        code, log = self.run_cli(
            users,
            "--default-pin",
            "--pin-policy",
            "sdk",
            "--verbose",
            "--report",
            str(report),
            default_pin=pin,
        )

        self.assertEqual(code, 1)
        self.assertEqual(self.realm.pin("1001"), pin.encode())
        written = [log, report.read_text()]
        written += [path.read_text() for path in self.state_dir.glob("*.json")]
        for text in written:
            self.assertNotIn(pin, text)

    def test_a_token_that_reaches_a_log_line_is_redacted(self):
        user = self.api.add_user("1001")
        self.run_cli([user], mode="--dry-run")

        output = io.StringIO()
        cli.LOG.handlers[0].stream = output
        cli.LOG.info("unexpected: %s", user.access_token)

        self.assertIn("unexpected: [redacted]", output.getvalue())
        self.assertNotIn(user.access_token, output.getvalue())


if __name__ == "__main__":
    unittest.main()
