"""PINs: the rules every PIN must pass, and each source of PINs."""

from __future__ import annotations

import shutil
import stat
import tempfile
import unittest
from pathlib import Path

from chat_xdk import Chat, ChatXdkError, InvalidInputError

from xchat_key_setup.pins import (
    EARLIER_DIGITS,
    HASHED,
    LAST_FOUR,
    RANDOM,
    DefaultPin,
    GeneratedPins,
    PinError,
    PinFile,
    PinMissing,
    PinPolicy,
    PinProvider,
    PinResolver,
    UserIdPins,
    check_pin,
    check_pin_strength,
    check_pins,
    load_pin_resolver,
    pin_from_user_id,
)

#: The four-digit PINs the Chat XDK refuses.
WEAK_FOUR_DIGIT_PINS = sorted(
    [digit * 4 for digit in "0123456789"]
    + ["0123", "1234", "2345", "3456", "4567", "5678", "6789"]
    + ["9876", "8765", "7654", "6543", "5432", "4321", "3210"]
)


def resolve_from_table(user_id):
    """A partner's resolver, loaded by name in the tests below."""
    return {"1001": "2580", "1002": "1357"}.get(user_id)


class TablePins(PinProvider):
    def pin_for(self, user_id):
        return bytearray(b"2468")


NOT_A_RESOLVER = "a string"


_SDK = Chat()


def sdk_accepts(pin: bytes) -> bool:
    """Whether the real Chat XDK accepts ``pin`` as a new PIN. ``setup``
    checks the PIN first, so with no Juicebox config a usable PIN gets as
    far as the missing config and a weak one does not."""
    try:
        _SDK.setup(pin)
    except InvalidInputError as err:
        if "Weak PIN" not in str(err):
            raise
        return False
    except ChatXdkError:
        return True
    raise AssertionError("setup worked with no Juicebox config")


def accepted(pin: bytes, policy: PinPolicy) -> bool:
    try:
        check_pin(pin, policy)
    except PinError:
        return False
    return True


class TempDirTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="xchat-key-setup-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def write(self, name, text):
        path = self.tmp / name
        path.write_text(text)
        return path


class Rules(unittest.TestCase):
    def test_every_four_digit_pin_gets_the_answer_the_sdk_gives(self):
        refused = []
        for number in range(10_000):
            pin = f"{number:04d}".encode()
            ours = accepted(pin, PinPolicy.X_APP)
            self.assertEqual(ours, sdk_accepts(pin), pin)
            if not ours:
                refused.append(pin.decode())

        self.assertEqual(refused, WEAK_FOUR_DIGIT_PINS)

    def test_the_sdk_policy_gets_the_answer_the_sdk_gives(self):
        pins = [b"", b"123", b"aaaa", b"abcd", b"dcba", b"34567", b"987654", b"0123456789"]
        pins += [b"1223", b"8901", b"9012", b"135790", b"Xk92mf", b"correct horse", b"    "]
        pins += ["١٢٣٤".encode(), "１２３４".encode(), b"12\n4", b"\x00\x01\x02\x03"]
        for pin in pins:
            with self.subTest(pin=pin):
                self.assertEqual(accepted(pin, PinPolicy.SDK), sdk_accepts(pin))

    def test_the_strength_rules(self):
        for weak in (b"", b"123", b"0000", b"aaaa", b"1234", b"4321", b"34567", b"987654"):
            with self.subTest(pin=weak), self.assertRaises(PinError):
                check_pin_strength(weak)
        for fine in (b"1357", b"1235", b"0001", b"abcd", b"Xk92mf", b"1223", b"8901", b"9012"):
            with self.subTest(pin=fine):
                check_pin_strength(fine)

    def test_the_x_app_policy_takes_exactly_four_digits(self):
        not_four_digits = [b"135", b"13579", b"135790", b"Xk92mf", b"13 7", b" 1357", b"1357\n"]
        not_four_digits += [b"-135", b"1.35", "١٣٥٧".encode(), "１３５７".encode()]
        for pin in not_four_digits:
            with self.subTest(pin=pin), self.assertRaises(PinError) as raised:
                check_pin(pin, PinPolicy.X_APP)
            self.assertIn("exactly 4 digits", str(raised.exception))
        for fine in (b"2580", b"0042", b"8901", b"9012", b"1223", b"0001"):
            with self.subTest(pin=fine):
                check_pin(fine, PinPolicy.X_APP)

    def test_the_x_app_policy_is_the_default_and_keeps_the_strength_rules(self):
        reasons = {
            b"0000": "the PIN must not be a single repeated character",
            b"1234": "the PIN must not be a sequential run of digits",
            b"3210": "the PIN must not be a sequential run of digits",
        }
        for pin, reason in reasons.items():
            with self.subTest(pin=pin), self.assertRaises(PinError) as raised:
                check_pin(pin)
            self.assertEqual(str(raised.exception), reason)

    def test_a_reason_never_contains_the_pin(self):
        for pin in (b"4321", b"7777", b"975"):
            for policy in PinPolicy:
                with self.subTest(pin=pin, policy=policy), self.assertRaises(PinError) as raised:
                    check_pin(pin, policy)
                self.assertNotIn(pin.decode(), str(raised.exception))


class OneDefaultPin(unittest.TestCase):
    def test_every_user_gets_the_default_pin(self):
        pins = DefaultPin(" 2580\n")

        self.assertEqual(pins.pin_for("1001"), bytearray(b"2580"))
        self.assertEqual(pins.pin_for("1002"), bytearray(b"2580"))
        self.assertEqual(check_pins(pins, ["1001", "1002"]).unusable, {})

    def test_each_caller_gets_its_own_buffer_to_zero(self):
        pins = DefaultPin("2580")
        first = pins.pin_for("1001")
        first[:] = bytes(len(first))

        self.assertEqual(pins.pin_for("1001"), bytearray(b"2580"))

    def test_an_unusable_default_pin_is_refused_when_it_is_given(self):
        for pin in ("1234", "0000", "975", "13579", "Xk92mf", "9876"):
            with self.subTest(pin=pin), self.assertRaises(PinError) as raised:
                DefaultPin(pin)
            self.assertIn("the default PIN cannot be used", str(raised.exception))
            self.assertNotIn(pin, str(raised.exception))
        for empty in ("", "   ", b""):
            with self.subTest(pin=empty), self.assertRaises(PinMissing):
                DefaultPin(empty)

    def test_the_sdk_policy_allows_a_longer_default_pin(self):
        pins = DefaultPin("Xk92mf", PinPolicy.SDK)

        self.assertEqual(pins.pin_for("1001"), bytearray(b"Xk92mf"))
        with self.assertRaises(PinError):
            DefaultPin("aaaaaa", PinPolicy.SDK)


class PinsFromAFile(TempDirTestCase):
    def test_csv(self):
        pins = PinFile(self.write("pins.csv", "user_id,pin\n1001,2580\n1002, 0042 \n1003,\n"))

        self.assertEqual(pins.pin_for("1001"), bytearray(b"2580"))
        self.assertEqual(pins.pin_for("1002"), bytearray(b"0042"))
        for missing in ("1003", "1004"):
            with self.subTest(user=missing), self.assertRaises(PinMissing) as raised:
                pins.pin_for(missing)
            self.assertEqual(str(raised.exception), f"no PIN for user {missing} in pins.csv")

    def test_a_users_file_can_carry_the_pins(self):
        path = self.write(
            "users.csv", "user_id,access_token,pin\n1001,token-a,2580\n1002,token-b,1357\n"
        )

        self.assertEqual(PinFile(path).pin_for("1002"), bytearray(b"1357"))

    def test_json_lines(self):
        path = self.write(
            "pins.jsonl",
            '{"user_id": "1001", "pin": "2580"}\n\n{"user_id": 1002, "pin": "0042"}\n',
        )
        pins = PinFile(path)

        self.assertEqual(pins.pin_for("1001"), bytearray(b"2580"))
        self.assertEqual(pins.pin_for("1002"), bytearray(b"0042"))

    def test_a_json_map(self):
        pins = PinFile(self.write("pins.json", '{"1001": "2580", "1002": "0042", "1003": null}'))

        self.assertEqual(pins.pin_for("1001"), bytearray(b"2580"))
        self.assertEqual(pins.pin_for("1002"), bytearray(b"0042"))
        with self.assertRaises(PinMissing):
            pins.pin_for("1003")

    def test_files_that_cannot_be_read_as_pins_are_refused_without_echoing_a_pin(self):
        cases = {
            "no header": ("pins.csv", "1001,8642\n", "header row"),
            "no pin column": ("pins.csv", "user_id,passcode\n1001,8642\n", "header row"),
            "two PINs for one user": (
                "pins.csv",
                "user_id,pin\n1001,8642\n1001,9753\n",
                "line 3: user 1001 is listed twice",
            ),
            "a JSON number": ("pins.json", '{"1001": 8642}', "user 1001: the PIN must be a string"),
            "a JSON list": ("pins.json", '["8642"]', "expected a JSON object"),
            "broken JSON": ("pins.json", '{"1001": "8642"', "not valid JSON"),
            "a JSON Lines number": (
                "pins.jsonl",
                '{"user_id": "1001", "pin": 8642}\n',
                "line 1: the PIN must be a string",
            ),
            "a broken JSON line": (
                "pins.jsonl",
                '{"user_id": "1001", "pin": "8642"}\nnot json 8642\n',
                "line 2: not valid JSON",
            ),
        }
        for name, (file_name, text, expected) in cases.items():
            with self.subTest(name), self.assertRaises(PinError) as raised:
                PinFile(self.write(file_name, text))
            self.assertIn(expected, str(raised.exception))
            self.assertNotIn("8642", str(raised.exception))

    def test_a_user_listed_twice_with_the_same_pin_is_fine(self):
        pins = PinFile(self.write("pins.csv", "user_id,pin\n1001,2580\n1001,2580\n"))

        self.assertEqual(pins.pin_for("1001"), bytearray(b"2580"))

    def test_a_missing_file_is_an_error(self):
        with self.assertRaises(OSError):
            PinFile(self.tmp / "missing.csv")


class PinsFromAResolver(unittest.TestCase):
    def test_the_function_is_asked_once_per_user(self):
        asked = []

        def resolve(user_id):
            asked.append(user_id)
            return {"1001": "2580", "1002": b"1357", "1003": " 0042 "}.get(user_id)

        pins = PinResolver(resolve)

        self.assertEqual(pins.pin_for("1001"), bytearray(b"2580"))
        self.assertEqual(pins.pin_for("1001"), bytearray(b"2580"))
        self.assertEqual(pins.pin_for("1002"), bytearray(b"1357"))
        self.assertEqual(pins.pin_for("1003"), bytearray(b"0042"))
        self.assertEqual(asked, ["1001", "1002", "1003"])

    def test_no_answer_is_a_missing_pin(self):
        for nothing in (None, "", "  ", b""):
            with self.subTest(answer=nothing), self.assertRaises(PinMissing):
                PinResolver(lambda user_id, answer=nothing: answer).pin_for("1001")

    def test_a_failing_function_is_reported_without_its_message(self):
        def resolve(user_id):
            raise KeyError("no row for the PIN 8642")

        with self.assertRaises(PinError) as raised:
            PinResolver(resolve).pin_for("1001")

        self.assertEqual(str(raised.exception), "the PIN resolver failed for user 1001 (KeyError)")

    def test_an_answer_that_is_not_text_is_refused(self):
        with self.assertRaises(PinError) as raised:
            PinResolver(lambda user_id: 8642).pin_for("1001")

        self.assertNotIn("8642", str(raised.exception))

    def test_a_resolver_is_loaded_by_module_and_name(self):
        pins = load_pin_resolver("tests.test_pins:resolve_from_table")

        self.assertEqual(pins.pin_for("1002"), bytearray(b"1357"))
        with self.assertRaises(PinMissing):
            pins.pin_for("1003")

    def test_a_pin_provider_class_is_loaded_too(self):
        pins = load_pin_resolver("tests.test_pins:TablePins")

        self.assertIsInstance(pins, TablePins)

    def test_bad_specs_are_refused(self):
        for spec in (
            "resolve",
            "tests.test_pins:",
            "no_such_module:resolve",
            "tests.test_pins:missing",
            "tests.test_pins:NOT_A_RESOLVER",
        ):
            with self.subTest(spec=spec), self.assertRaises(PinError):
                load_pin_resolver(spec)


class PinsFromUserIds(TempDirTestCase):
    def test_the_last_four_digits(self):
        ids = {
            "1865432109876542580": "2580",
            "783214": "3214",
            "1000000000000000042": "0042",
            "5001": "5001",
            "42": "0042",
            "7": "0007",
        }
        for user_id, pin in ids.items():
            with self.subTest(user_id=user_id):
                self.assertEqual(pin_from_user_id(user_id), (pin, LAST_FOUR))

    def test_earlier_digits_when_the_last_four_are_not_a_usable_pin(self):
        ids = {
            # 6789 is a run, so the four digits one place earlier: 0678.
            "1000006789": "0678",
            # 0000 is repeated; one place earlier is 4000.
            "44440000": "4000",
            "1003210": "0321",
            # Every window from 3210 back to 9876 is a run. 0987 is not.
            "1865432109876543210": "0987",
            # Every window from 6789 back to 0123 is a run. 9012 is not: 9 to 0 is no step.
            "1234567890123456789": "9012",
        }
        for user_id, pin in ids.items():
            with self.subTest(user_id=user_id):
                self.assertEqual(pin_from_user_id(user_id), (pin, EARLIER_DIGITS))

    def test_a_hash_when_no_four_digits_in_a_row_are_usable(self):
        ids = {
            "0": "6711",
            "123": "0643",
            "1111": "9349",
            "3210": "5986",
            "12345678": "4993",
            "99999999": "2788",
        }
        for user_id, pin in ids.items():
            with self.subTest(user_id=user_id):
                self.assertEqual(pin_from_user_id(user_id), (pin, HASHED))

    def test_every_derived_pin_is_usable_and_the_same_every_time(self):
        ids = [str(number) for number in range(12_000)]
        ids += [f"18654321098765{ending}" for ending in WEAK_FOUR_DIGIT_PINS]
        ids += [weak * 4 for weak in WEAK_FOUR_DIGIT_PINS]
        ids += [digit * length for digit in "0123456789" for length in range(1, 21)]
        for user_id in ids:
            pin, rule = pin_from_user_id(user_id)
            check_pin(pin.encode(), PinPolicy.X_APP)
            self.assertEqual(pin_from_user_id(user_id), (pin, rule))
            self.assertTrue(sdk_accepts(pin.encode()), user_id)

    def test_only_the_weak_endings_miss_the_last_four_digits(self):
        for number in range(10_000):
            ending = f"{number:04d}"
            _, rule = pin_from_user_id(f"1865432109870{ending}")
            self.assertEqual(rule != LAST_FOUR, ending in WEAK_FOUR_DIGIT_PINS, ending)

    def test_an_id_that_is_not_a_number_gives_no_pin(self):
        for user_id in ("", "someone", "12a4", "-123", "١٢٣٤", "1234 "):
            with self.subTest(user_id=user_id), self.assertRaises(PinError):
                pin_from_user_id(user_id)

    def test_a_derived_pin_is_on_the_handoff_file_before_it_is_returned(self):
        path = self.tmp / "handoff" / "pins.csv"

        first = UserIdPins(path).pin_for("1000006789")
        on_file = path.read_text()
        again = UserIdPins(path).pin_for("1000006789")

        self.assertEqual(first, bytearray(b"0678"))
        self.assertEqual(on_file, "user_id,pin,source\n1000006789,0678,earlier-digits\n")
        self.assertEqual(again, first)
        self.assertEqual(path.read_text(), on_file)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_the_rule_behind_each_pin(self):
        pins = UserIdPins(self.tmp / "pins.csv")

        self.assertEqual(pins.rule_for("5001"), LAST_FOUR)
        self.assertEqual(pins.rule_for("1000006789"), EARLIER_DIGITS)
        self.assertEqual(pins.rule_for("1111"), HASHED)

    def test_a_pin_an_earlier_run_left_on_file_is_replaced_by_the_derived_one(self):
        # 1000006789 was given a random PIN by a run that did not finish it.
        path = self.write(
            "pins.csv",
            "user_id,pin,source\n5001,5001,last-four\n1000006789,2468,random\n7,0007,last-four\n",
        )
        pins = UserIdPins(path)

        check_pins(pins, ["5001", "1000006789", "7"])
        self.assertIn("1000006789,2468,random", path.read_text())

        self.assertEqual(pins.pin_for("1000006789"), bytearray(b"0678"))
        self.assertEqual(pins.pin_for("5001"), bytearray(b"5001"))
        self.assertEqual(
            path.read_text(),
            "user_id,pin,source\n"
            "5001,5001,last-four\n1000006789,0678,earlier-digits\n7,0007,last-four\n",
        )
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual([entry.name for entry in self.tmp.iterdir()], ["pins.csv"])


class RandomPins(TempDirTestCase):
    def test_a_generated_pin_is_written_before_it_is_returned_and_stays_the_same(self):
        path = self.tmp / "handoff" / "pins.csv"

        first = GeneratedPins(path).pin_for("1001")
        on_file = path.read_text()
        again = GeneratedPins(path).pin_for("1001")

        self.assertEqual(on_file, f"user_id,pin,source\n1001,{first.decode()},random\n")
        self.assertEqual(again, first)
        self.assertEqual(path.read_text(), on_file)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_a_handoff_file_left_readable_by_others_is_made_private(self):
        path = self.write("pins.csv", "user_id,pin,source\n1001,2580,random\n")
        path.chmod(0o644)

        GeneratedPins(path).pin_for("1002")

        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_a_pin_written_by_hand_is_kept(self):
        path = self.write("pins.csv", "user_id,pin\n1001,2580\n")

        self.assertEqual(GeneratedPins(path).pin_for("1001"), bytearray(b"2580"))
        self.assertEqual(path.read_text(), "user_id,pin\n1001,2580\n")

    def test_a_pin_derived_from_a_user_id_by_an_earlier_run_is_not_kept(self):
        path = self.write("pins.csv", "user_id,pin,source\n1001,1001,last-four\n1002,8520,random\n")
        pins = GeneratedPins(path)

        chosen = pins.pin_for("1001").decode()

        self.assertEqual(pins.pin_for("1002"), bytearray(b"8520"))
        self.assertEqual(
            path.read_text(), f"user_id,pin,source\n1001,{chosen},{RANDOM}\n1002,8520,random\n"
        )

    def test_generated_pins_are_four_usable_digits(self):
        pins = GeneratedPins(self.tmp / "pins.csv")

        for user in range(300):
            check_pin(pins.pin_for(str(user)), PinPolicy.X_APP)

    def test_generated_pins_of_another_length(self):
        pins = GeneratedPins(self.tmp / "pins.csv", length=6)

        for user in range(200):
            pin = pins.pin_for(str(user))
            self.assertRegex(pin.decode(), r"^\d{6}$")
            check_pin(pin, PinPolicy.SDK)

    def test_a_generated_pin_cannot_be_shorter_than_four(self):
        with self.assertRaises(PinError):
            GeneratedPins(self.tmp / "pins.csv", length=3)


class CheckingBeforeARun(TempDirTestCase):
    def test_every_problem_is_found_and_none_names_a_pin(self):
        path = self.write(
            "pins.csv",
            "user_id,pin\n1001,2580\n1002,4321\n1003,7777\n1004,975\n1005,Xk92mf\n1006,\n",
        )
        users = ["1001", "1002", "1003", "1004", "1005", "1006", "1007"]

        found = check_pins(PinFile(path), users)

        four_digits = "the PIN must be exactly 4 digits (0-9), which is what the X apps accept"
        self.assertEqual(
            found.unusable,
            {
                "1002": "the PIN must not be a sequential run of digits",
                "1003": "the PIN must not be a single repeated character",
                "1004": four_digits,
                "1005": four_digits,
            },
        )
        self.assertEqual(found.missing, ["1006", "1007"])

    def test_the_sdk_policy_allows_what_the_x_apps_do_not(self):
        path = self.write("pins.csv", "user_id,pin\n1001,Xk92mf\n1002,135790\n1003,aaaaaa\n")

        found = check_pins(PinFile(path), ["1001", "1002", "1003"], PinPolicy.SDK)

        self.assertEqual(list(found.unusable), ["1003"])

    def test_checking_creates_no_pin_and_no_file(self):
        path = self.tmp / "pins.csv"
        for pins in (GeneratedPins(path), UserIdPins(path)):
            with self.subTest(source=type(pins).__name__):
                found = check_pins(pins, ["1001", "1111", "1000006789"])

                self.assertEqual((found.unusable, found.missing), ({}, []))
                self.assertFalse(path.exists())

    def test_an_unusable_random_pin_on_the_handoff_file_is_found(self):
        path = self.write(
            "pins.csv",
            "user_id,pin,source\n1001,1234,random\n1002,135790,random\n1003,2580,random\n",
        )

        found = check_pins(GeneratedPins(path), ["1001", "1002", "1003", "1004"])

        self.assertEqual(
            found.unusable,
            {
                "1001": "the PIN on file in pins.csv cannot be used: "
                "the PIN must not be a sequential run of digits",
                "1002": "the PIN on file in pins.csv cannot be used: the PIN must be "
                "exactly 4 digits (0-9), which is what the X apps accept",
            },
        )
        self.assertEqual(check_pins(UserIdPins(path), ["1001", "1002", "1003"]).unusable, {})

    def test_a_resolver_is_asked_once_even_when_checked_first(self):
        asked = []

        def resolve(user_id):
            asked.append(user_id)
            return "2580"

        pins = PinResolver(resolve)
        check_pins(pins, ["1001", "1002"])
        pins.pin_for("1001")

        self.assertEqual(asked, ["1001", "1002"])


if __name__ == "__main__":
    unittest.main()
