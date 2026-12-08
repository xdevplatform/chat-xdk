"""Command line for the key-setup tool. See the README for a walkthrough."""

from __future__ import annotations

import argparse
import getpass
import logging
import os
import sys
import traceback
from pathlib import Path
from typing import Callable, Optional, Sequence

import chat_xdk
from chat_xdk import Chat

from .connectors import ConnectorError, JuiceboxConnector, KeyStorageConnector, load_connector
from .pins import (
    LAST_FOUR,
    X_APP_PIN_LENGTH,
    DefaultPin,
    GeneratedPins,
    PinError,
    PinFile,
    PinPolicy,
    PinProvider,
    UserIdPins,
    check_pins,
    load_pin_resolver,
)
from .runner import NEEDS_ATTENTION, KeySetupRunner, Status, summarize, write_report
from .state import StateError, StateStore
from .users import UserFileError, load_users
from .x_api import DEFAULT_BASE_URL, XApiClient

MIN_SDK_VERSION = (0, 8, 0)

DEFAULT_PIN_ENV = "XCHAT_DEFAULT_PIN"

EXIT_OK = 0
EXIT_NEEDS_ATTENTION = 1
EXIT_USAGE = 2

LOG = logging.getLogger("xchat_key_setup")


class _Redact(logging.Filter):
    """Replace known secrets (user tokens, the consumer secret) in every log
    line. A backstop: no code path logs one on purpose.

    PINs are left out deliberately. A four-digit PIN is a substring of many
    user ids, so redacting it would corrupt the log and reveal the PIN by
    where the redactions fall. PINs are kept out of logs by never being
    passed to them.
    """

    def __init__(self, secrets: Sequence[str]) -> None:
        super().__init__()
        self._secrets = sorted({s for s in secrets if len(s) >= 8}, key=len, reverse=True)

    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        if record.exc_info:
            message += "\n" + "".join(traceback.format_exception(*record.exc_info)).rstrip()
            record.exc_info = None
        for secret in self._secrets:
            message = message.replace(secret, "[redacted]")
        record.msg, record.args = message, None
        return True


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m xchat_key_setup",
        description=(
            "Set up X Chat keys for the connected users of an Enterprise app. For each "
            "user with no public keys: generate a key pair with the Chat XDK, register "
            "the public key, and store the private keys in Juicebox under a PIN (or in "
            "your own key storage). Users who already have keys are left unchanged."
        ),
    )
    parser.add_argument(
        "--users",
        required=True,
        type=Path,
        help="CSV or JSON Lines file of connected users and their tokens (see the README)",
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--dry-run",
        action="store_true",
        help="look up each user and report what a real run would do; changes nothing",
    )
    mode.add_argument(
        "--confirm",
        action="store_true",
        help="register keys for the users who have none. Without it nothing is written",
    )
    parser.add_argument(
        "--state-dir",
        type=Path,
        default=Path("state"),
        help="directory for progress and not-yet-stored private keys (default: ./state)",
    )
    parser.add_argument(
        "--connector",
        action="append",
        metavar="SPEC",
        help=(
            "where private keys are stored: juicebox (default), directory:/path, or "
            "module:Class for your own. Repeat to store in several"
        ),
    )
    pin_options = parser.add_argument_group(
        "PINs",
        "Where each user's Juicebox PIN comes from. Choose one source; the default is a "
        "random PIN per user. Every PIN is checked before anything is changed.",
    )
    source = pin_options.add_mutually_exclusive_group()
    source.add_argument(
        "--default-pin",
        action="store_true",
        help=(
            f"one PIN for every user, read from the {DEFAULT_PIN_ENV} environment variable, "
            "or asked for at the terminal when that is not set"
        ),
    )
    source.add_argument(
        "--pins-file",
        type=Path,
        metavar="FILE",
        help="a PIN you chose for each user: CSV or .jsonl with user_id and pin, or a .json map",
    )
    source.add_argument(
        "--pin-resolver",
        metavar="MODULE:FUNCTION",
        help="a PIN you chose for each user, from your own function(user_id)",
    )
    source.add_argument(
        "--pin-from-user-id",
        action="store_true",
        help=(
            "derive each PIN from the user id: its last four digits, or a fallback when "
            "those are not a usable PIN. Guessable, because a user id is public"
        ),
    )
    pin_options.add_argument(
        "--pin-policy",
        choices=[policy.value for policy in PinPolicy],
        default=PinPolicy.X_APP.value,
        help=(
            "which PINs are accepted: x-app (default) is exactly four digits, the only "
            "PINs the X apps take; sdk is four or more characters, for accounts that "
            "are never unlocked in an X app"
        ),
    )
    pin_options.add_argument(
        "--pin-handoff-file",
        type=Path,
        metavar="FILE",
        help="where random and derived PINs are written (default: <state-dir>/pins.csv)",
    )
    pin_options.add_argument(
        "--pin-length",
        type=int,
        metavar="N",
        default=X_APP_PIN_LENGTH,
        help=(
            f"digits in a random PIN (default: {X_APP_PIN_LENGTH}; "
            "another length needs --pin-policy sdk)"
        ),
    )
    parser.add_argument(
        "--client-app-id",
        help="your app id; reports whether each account's connected_apps lists it",
    )
    parser.add_argument("--report", type=Path, help="write per-user results to this JSON file")
    parser.add_argument("--api-base-url", default=DEFAULT_BASE_URL, help=argparse.SUPPRESS)
    parser.add_argument(
        "--juicebox-min-interval",
        type=float,
        default=2.5,
        help="least seconds between Juicebox round trips (default: 2.5)",
    )
    parser.add_argument(
        "--max-rate-limit-wait",
        type=float,
        default=900.0,
        help="longest a rate-limited lookup waits for its reset, in seconds (default: 900)",
    )
    parser.add_argument(
        "--stop-after-rate-limits",
        type=int,
        default=3,
        help="stop when registration is rate limited for this many users in a row (default: 3)",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="log debug detail")
    return parser


def _sdk_version() -> tuple[int, ...]:
    parts = []
    for part in chat_xdk.__version__.split(".")[:3]:
        digits = "".join(ch for ch in part if ch.isdigit())
        parts.append(int(digits or 0))
    return tuple(parts)


def _handoff_path(args: argparse.Namespace) -> Path:
    return args.pin_handoff_file or args.state_dir / "pins.csv"


def _default_pin(policy: PinPolicy) -> DefaultPin:
    pin = os.environ.get(DEFAULT_PIN_ENV)
    if not pin:
        if not sys.stdin.isatty():
            raise PinError(
                f"--default-pin needs the PIN in the {DEFAULT_PIN_ENV} environment variable"
            )
        pin = getpass.getpass("Default PIN for every user: ")
        if getpass.getpass("The same PIN again: ") != pin:
            raise PinError("the two PINs you typed are not the same")
    return DefaultPin(pin, policy)


def _pin_provider(args: argparse.Namespace, policy: PinPolicy) -> PinProvider:
    if args.default_pin:
        return _default_pin(policy)
    if args.pins_file:
        return PinFile(args.pins_file)
    if args.pin_resolver:
        return load_pin_resolver(args.pin_resolver)
    if args.pin_from_user_id:
        return UserIdPins(_handoff_path(args))
    if policy is PinPolicy.X_APP and args.pin_length != X_APP_PIN_LENGTH:
        raise PinError(
            f"--pin-length {args.pin_length} needs --pin-policy sdk: "
            f"the X apps accept PINs of exactly {X_APP_PIN_LENGTH} digits"
        )
    return GeneratedPins(_handoff_path(args), args.pin_length)


def _listed(user_ids: Sequence[str], limit: int = 20) -> str:
    shown = ", ".join(user_ids[:limit])
    more = len(user_ids) - limit
    return f"{shown} and {more} more" if more > 0 else shown


def _pins_usable(pins: PinProvider, user_ids: Sequence[str], policy: PinPolicy) -> bool:
    """Check every user's PIN before the run and log what was found, one
    line per user with a problem. ``False`` means the run must not start."""
    found = check_pins(pins, user_ids, policy)
    for user_id, reason in found.unusable.items():
        LOG.error("user %s: %s", user_id, reason)
    if found.unusable:
        LOG.error(
            "%d of %d users have a PIN that cannot be used. Nothing was changed: "
            "fix the PINs and run again.",
            len(found.unusable),
            len(user_ids),
        )
        return False
    if found.missing:
        LOG.warning(
            "no PIN for %d of %d users; each is skipped if it turns out to need keys: %s",
            len(found.missing),
            len(user_ids),
            _listed(found.missing),
        )
    if isinstance(pins, DefaultPin):
        LOG.warning(
            "one default PIN protects every account this run sets up: anyone who learns it "
            "can unlock them all. Have each user change the PIN after the first unlock."
        )
    if isinstance(pins, UserIdPins):
        LOG.warning(
            "PINs derived from user ids are guessable: a user id is public, so the PIN is "
            "no secret. Have each user change the PIN after the first unlock."
        )
        fallback = [u for u in user_ids if pins.rule_for(u) != LAST_FOUR]
        for user_id in fallback:
            LOG.info(
                "user %s: the last four digits of the id are not a usable PIN; "
                "a fallback PIN derived from the id is used instead",
                user_id,
            )
        LOG.info(
            "PINs from user ids: the last four digits for %d users, a fallback for %d",
            len(user_ids) - len(fallback),
            len(fallback),
        )
    return True


def _connectors(
    args: argparse.Namespace, chat_factory: Callable[..., Chat]
) -> list[KeyStorageConnector]:
    policy = PinPolicy(args.pin_policy)

    def juicebox() -> JuiceboxConnector:
        return JuiceboxConnector(
            _pin_provider(args, policy),
            pin_policy=policy,
            chat_factory=chat_factory,
            min_interval=args.juicebox_min_interval,
        )

    specs = args.connector or ["juicebox"]
    pin_source = args.default_pin or args.pins_file or args.pin_resolver or args.pin_from_user_id
    if pin_source and "juicebox" not in specs:
        raise PinError("a PIN source was given, but only the juicebox connector uses PINs")
    connectors = [load_connector(spec, juicebox=juicebox) for spec in specs]
    names = [connector.name for connector in connectors]
    if len(set(names)) != len(names):
        raise ConnectorError("each connector needs a distinct name")
    return connectors


def main(argv: Optional[Sequence[str]] = None, *, chat_factory: Callable[..., Chat] = Chat) -> int:
    args = _parser().parse_args(argv)
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    LOG.handlers[:] = [handler]
    LOG.setLevel(logging.DEBUG if args.verbose else logging.INFO)
    LOG.propagate = False

    if _sdk_version() < MIN_SDK_VERSION:
        LOG.error(
            "chatxdk %s is too old: the connected apps flow needs 0.8.0 or later",
            chat_xdk.__version__,
        )
        return EXIT_USAGE

    consumer_key = os.environ.get("X_CONSUMER_KEY") or None
    consumer_secret = os.environ.get("X_CONSUMER_SECRET") or None
    try:
        users = load_users(args.users)
        if any(user.uses_oauth1 for user in users) and not (consumer_key and consumer_secret):
            raise UserFileError(
                "OAuth 1.0a tokens need X_CONSUMER_KEY and X_CONSUMER_SECRET in the environment"
            )
        handler.addFilter(
            _Redact(
                [secret for user in users for secret in user.secrets()] + [consumer_secret or ""]
            )
        )
        connectors = _connectors(args, chat_factory)
        api = XApiClient(
            base_url=args.api_base_url,
            consumer_key=consumer_key,
            consumer_secret=consumer_secret,
            max_rate_limit_wait=args.max_rate_limit_wait,
        )
    except (UserFileError, PinError, ConnectorError, OSError, ValueError) as err:
        LOG.error("%s", err)
        return EXIT_USAGE
    juicebox = next((c for c in connectors if isinstance(c, JuiceboxConnector)), None)
    pins = juicebox.pins if juicebox else None
    if juicebox and not _pins_usable(
        juicebox.pins, [user.user_id for user in users], juicebox.pin_policy
    ):
        return EXIT_USAGE

    state = StateStore(args.state_dir)
    runner = KeySetupRunner(
        api=api,
        state=state,
        connectors=connectors,
        dry_run=args.dry_run,
        client_app_id=args.client_app_id,
        chat_factory=chat_factory,
        stop_after_rate_limits=args.stop_after_rate_limits,
        logger=LOG,
    )
    LOG.info(
        "%s: %d users, key storage: %s",
        "dry run (nothing will be changed)" if args.dry_run else "key setup",
        len(users),
        ", ".join(connector.name for connector in connectors),
    )
    try:
        results = runner.run(users)
    except (StateError, ConnectorError, OSError) as err:
        LOG.error("%s", err)
        return EXIT_USAGE

    counts = summarize(results)
    LOG.info("done: %s", ", ".join(f"{count} {status}" for status, count in sorted(counts.items())))
    pending = state.pending_key_users()
    if pending:
        LOG.warning(
            "%d users have private keys waiting in %s; rerun to finish them: %s",
            len(pending),
            args.state_dir,
            ", ".join(pending),
        )
    if counts.get(Status.SET_UP.value) and isinstance(pins, (GeneratedPins, UserIdPins)):
        LOG.info(
            "the PINs are in %s: deliver each to its user, then delete the file",
            _handoff_path(args),
        )
    if args.report:
        try:
            write_report(args.report, results, dry_run=args.dry_run)
        except OSError as err:
            LOG.error("could not write the report: %s", err.strerror)
            return EXIT_USAGE
        LOG.info("report written to %s", args.report)
    if any(result.status in NEEDS_ATTENTION for result in results):
        return EXIT_NEEDS_ATTENTION
    return EXIT_OK
