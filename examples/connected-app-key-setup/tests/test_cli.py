"""The command line: modes, exit codes, the report, and that no output ever
carries a private key, a PIN or a token."""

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

    def run_cli(self, users, *extra, mode="--confirm"):
        """Run the CLI; return its exit code and everything it wrote to
        stderr and stdout."""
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
        environment = {"X_CONSUMER_KEY": CONSUMER_KEY, "X_CONSUMER_SECRET": CONSUMER_SECRET}
        with (
            contextlib.redirect_stderr(output),
            contextlib.redirect_stdout(output),
            mock.patch.dict(os.environ, environment),
        ):
            code = cli.main(argv, chat_factory=self.chat_factory)
        return code, output.getvalue()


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
        rows = handoff.read_text().splitlines()
        self.assertEqual(rows[0], "user_id,pin")
        self.assertEqual(len(rows), 2)
        user_id, pin = rows[1].split(",")
        self.assertEqual(user_id, "1001")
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

        code, log = self.run_cli(
            users, "--pins-file", str(pins_file), "--report", str(report), "--verbose"
        )
        self.assertEqual(code, 1)
        _, rerun_log = self.run_cli(
            users, "--pins-file", str(pins_file), "--report", str(report), "--verbose"
        )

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
