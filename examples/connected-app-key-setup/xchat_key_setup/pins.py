"""Where each user's Juicebox PIN comes from, and which PINs are usable.

The PIN protects the private keys in Juicebox, and the user needs it to
unlock X Chat in an X app. Five sources:

- ``GeneratedPins``: a random PIN per user, written to a handoff file.
- ``DefaultPin``: one PIN for every user.
- ``PinFile``: a PIN you chose for each user, from a CSV or JSON file.
- ``PinResolver``: a PIN you chose for each user, from your own function.
- ``UserIdPins``: a PIN derived from the user id. Guessable: see the class.

Every PIN, whatever its source, passes ``check_pin`` before it is used.

A provider must return the same PIN for a user on every call within a run:
the keys are stored under the PIN and then read back with it.

PINs are returned as ``bytearray`` so callers can zero them. Nothing in this
module logs a PIN or puts one in an error.
"""

from __future__ import annotations

import abc
import csv
import enum
import hashlib
import importlib
import json
import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Iterator, Optional, Union

MIN_PIN_LENGTH = 4
X_APP_PIN_LENGTH = 4


class PinError(Exception):
    """No usable PIN for a user. The message never contains the PIN."""


class PinMissing(PinError):
    """The source has no PIN for this user."""


class PinPolicy(str, enum.Enum):
    """Which PINs the tool accepts.

    ``X_APP``, the default, is what a person can type into an X app: exactly
    four digits. The passcode screen of the X apps keeps digits only and
    submits at the fourth, so the keys of an account with any other PIN
    could not be unlocked there. The Chat XDK's own rule applies on top.

    ``SDK`` is the Chat XDK's rule alone: four or more characters of any
    kind. Use it only for accounts that are never unlocked in an X app, for
    example ones your own service unlocks with ``Chat.unlock``.
    """

    X_APP = "x-app"
    SDK = "sdk"


def check_pin_strength(pin: bytes) -> None:
    """Reject a PIN the Chat XDK refuses at ``setup``: fewer than four
    characters, one repeated character, or an ascending or descending run of
    digits (``1234``, ``9876``).

    This mirrors ``validate_pin_strength`` in the SDK core
    (``crates/core/src/keys/juicebox.rs``), which stays the authority. The
    check here runs earlier, before a public key is registered, so a weak
    PIN fails while nothing has changed yet.
    """
    if len(pin) < MIN_PIN_LENGTH:
        raise PinError(f"the PIN must be at least {MIN_PIN_LENGTH} characters")
    if all(byte == pin[0] for byte in pin):
        raise PinError("the PIN must not be a single repeated character")
    steps = {(b - a) % 256 for a, b in zip(pin, pin[1:])}
    if pin.isdigit() and steps in ({1}, {255}):
        raise PinError("the PIN must not be a sequential run of digits")


def check_pin(pin: bytes, policy: PinPolicy = PinPolicy.X_APP) -> None:
    """Raise ``PinError`` unless ``pin`` is usable under ``policy``. Every
    PIN goes through this one check, whatever its source."""
    if policy is PinPolicy.X_APP and not (len(pin) == X_APP_PIN_LENGTH and pin.isdigit()):
        raise PinError(
            f"the PIN must be exactly {X_APP_PIN_LENGTH} digits (0-9), "
            "which is what the X apps accept"
        )
    check_pin_strength(pin)


def _zero(buffer: bytearray) -> None:
    buffer[:] = bytes(len(buffer))


class PinProvider(abc.ABC):
    @abc.abstractmethod
    def pin_for(self, user_id: str) -> bytearray:
        """The PIN for ``user_id``: the same one on every call. Raises
        ``PinMissing`` when there is none."""

    def check(self, user_id: str, policy: PinPolicy) -> None:
        """Raise ``PinError`` if this user's PIN is missing or not usable
        under ``policy``. Creates nothing and writes nothing, so it is safe
        before a run and in a dry run."""
        pin = self.pin_for(user_id)
        try:
            check_pin(pin, policy)
        finally:
            _zero(pin)


class DefaultPin(PinProvider):
    """One PIN for every user.

    Anyone who knows the default PIN knows the PIN of every account set up
    with it, so have each user change it after the first unlock.
    """

    def __init__(self, pin: Union[str, bytes], policy: PinPolicy = PinPolicy.X_APP) -> None:
        self._pin = pin.strip().encode() if isinstance(pin, str) else bytes(pin)
        if not self._pin:
            raise PinMissing("the default PIN is empty")
        try:
            check_pin(self._pin, policy)
        except PinError as err:
            raise PinError(f"the default PIN cannot be used: {err}") from None

    def pin_for(self, user_id: str) -> bytearray:
        return bytearray(self._pin)


def _csv_rows(path: Path) -> Iterator[tuple[str, object, object]]:
    with path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames or not {"user_id", "pin"} <= set(reader.fieldnames):
            raise PinError(f"{path.name}: the header row must include user_id and pin columns")
        for row in reader:
            yield f"line {reader.line_num}", row.get("user_id"), row.get("pin")


def _json_lines_rows(path: Path) -> Iterator[tuple[str, object, object]]:
    with path.open(encoding="utf-8") as handle:
        for number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except ValueError:
                raise PinError(f"{path.name} line {number}: not valid JSON") from None
            if not isinstance(row, dict):
                raise PinError(f"{path.name} line {number}: expected a JSON object")
            yield f"line {number}", row.get("user_id"), row.get("pin")


def _json_map_rows(path: Path) -> Iterator[tuple[str, object, object]]:
    try:
        with path.open(encoding="utf-8") as handle:
            pins = json.load(handle)
    except ValueError:
        raise PinError(f"{path.name}: not valid JSON") from None
    if not isinstance(pins, dict):
        raise PinError(f'{path.name}: expected a JSON object of "user id": "PIN" pairs')
    for user_id, pin in pins.items():
        yield f"user {user_id}", user_id, pin


def _rows_by_extension(path: Path) -> Iterator[tuple[str, object, object]]:
    suffix = path.suffix.lower()
    if suffix == ".json":
        return _json_map_rows(path)
    if suffix == ".jsonl":
        return _json_lines_rows(path)
    return _csv_rows(path)


def _read_pin_rows(path: Path, rows: Iterator[tuple[str, object, object]]) -> dict[str, str]:
    """The ``user_id`` to PIN pairs in ``rows``. A row with no PIN is
    skipped."""
    pins: dict[str, str] = {}
    for where, raw_user_id, raw_pin in rows:
        user_id = "" if raw_user_id is None else str(raw_user_id).strip()
        if not user_id or raw_pin is None:
            continue
        if not isinstance(raw_pin, str):
            # A JSON number has already lost its leading zeros.
            raise PinError(f"{path.name} {where}: the PIN must be a string, in quotes")
        pin = raw_pin.strip()
        if not pin:
            continue
        if pins.get(user_id, pin) != pin:
            raise PinError(f"{path.name} {where}: user {user_id} is listed twice with two PINs")
        pins[user_id] = pin
    return pins


class PinFile(PinProvider):
    """PINs you chose, one per user, read from a file.

    - CSV with a header row and ``user_id`` and ``pin`` columns. Other
      columns are ignored, so your users file can carry the PINs.
    - JSON Lines (``.jsonl``): one object per line with ``user_id`` and
      ``pin``.
    - JSON (``.json``): one object that maps each user id to its PIN.
    """

    def __init__(self, path: Path) -> None:
        self._path = Path(path)
        self._pins = _read_pin_rows(self._path, _rows_by_extension(self._path))

    def pin_for(self, user_id: str) -> bytearray:
        pin = self._pins.get(user_id)
        if not pin:
            raise PinMissing(f"no PIN for user {user_id} in {self._path.name}")
        return bytearray(pin.encode())


class PinResolver(PinProvider):
    """PINs you chose, one per user, from your own function.

    ``resolve(user_id)`` returns the user's PIN as ``str`` or ``bytes``, or
    ``None`` when it has none. It is called once per user in a run and the
    answer is kept in memory, so the PIN the keys are stored under is the
    PIN they are read back with.
    """

    def __init__(self, resolve: Callable[[str], Union[str, bytes, None]]) -> None:
        self._resolve = resolve
        self._pins: dict[str, bytes] = {}

    def pin_for(self, user_id: str) -> bytearray:
        if user_id not in self._pins:
            try:
                pin = self._resolve(user_id)
            except PinError:
                raise
            except Exception as err:  # noqa: BLE001 - the message could carry a PIN
                raise PinError(
                    f"the PIN resolver failed for user {user_id} ({type(err).__name__})"
                ) from None
            if pin is not None and not isinstance(pin, (str, bytes, bytearray)):
                raise PinError(f"the PIN resolver must return str or bytes for user {user_id}")
            self._pins[user_id] = (
                pin.strip().encode() if isinstance(pin, str) else bytes(pin or b"")
            )
        if not self._pins[user_id]:
            raise PinMissing(f"the PIN resolver has no PIN for user {user_id}")
        return bytearray(self._pins[user_id])


def load_pin_resolver(spec: str) -> PinProvider:
    """Build the provider a ``--pin-resolver module:name`` value names:
    a function ``name(user_id)`` that returns the PIN, or a ``PinProvider``
    subclass, which is called with no arguments."""
    module, _, name = spec.partition(":")
    if not module or not name:
        raise PinError(f"unknown PIN resolver {spec!r}: use module:function")
    try:
        target = getattr(importlib.import_module(module), name)
    except (ImportError, AttributeError) as err:
        raise PinError(f"cannot load PIN resolver {spec!r}: {err}") from None
    if isinstance(target, type) and issubclass(target, PinProvider):
        return target()
    if not callable(target):
        raise PinError(f"{spec!r} is not a function or a PinProvider")
    return PinResolver(target)


#: The ``source`` column of the handoff file: how each PIN was chosen.
RANDOM = "random"
LAST_FOUR = "last-four"
EARLIER_DIGITS = "earlier-digits"
HASHED = "hashed"

_HANDOFF_COLUMNS = ["user_id", "pin", "source"]


class _HandoffPins(PinProvider):
    """PINs the tool chooses, recorded in a handoff file as they are used.

    The handoff file (CSV, ``user_id,pin,source``, mode 0600) is how the
    PINs reach you: deliver each PIN to its user over a channel you trust,
    then delete the file. A PIN is written and synced to the file before it
    is used, so the PIN that protects a user's keys is always the one on
    file. ``source`` says how the PIN was chosen.
    """

    def __init__(self, path: Path) -> None:
        self._path = Path(path)
        #: user id to (PIN, source), in file order.
        self._rows: dict[str, tuple[str, str]] = {}
        if self._path.exists():
            self._read()

    def _read(self) -> None:
        with self._path.open(encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            if not reader.fieldnames or not {"user_id", "pin"} <= set(reader.fieldnames):
                raise PinError(
                    f"{self._path.name}: the header row must include user_id and pin columns"
                )
            for row in reader:
                user_id = (row.get("user_id") or "").strip()
                pin = (row.get("pin") or "").strip()
                if user_id and pin:
                    self._rows[user_id] = (pin, (row.get("source") or "").strip())

    @abc.abstractmethod
    def _kept(self, user_id: str) -> Optional[str]:
        """The PIN on file that this user keeps, if any."""

    @abc.abstractmethod
    def _choose(self, user_id: str) -> tuple[str, str]:
        """A PIN for a user who keeps none, and its source."""

    def _preview(self, user_id: str) -> Optional[str]:
        """The PIN ``_choose`` would return, when that is already decided."""
        return None

    def pin_for(self, user_id: str) -> bytearray:
        pin = self._kept(user_id)
        if pin is None:
            pin, source = self._choose(user_id)
            if self._rows.get(user_id) != (pin, source):
                self._record(user_id, pin, source)
        return bytearray(pin.encode())

    def check(self, user_id: str, policy: PinPolicy) -> None:
        kept = self._kept(user_id)
        pin = kept if kept is not None else self._preview(user_id)
        if pin is None:
            return
        try:
            check_pin(pin.encode(), policy)
        except PinError as err:
            if kept is None:
                raise
            raise PinError(f"the PIN on file in {self._path.name} cannot be used: {err}") from None

    def _record(self, user_id: str, pin: str, source: str) -> None:
        """Put the user's PIN on file, synced to disk, before it is used."""
        replaces = user_id in self._rows
        self._rows[user_id] = (pin, source)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        if replaces:
            # A row from an earlier run that chose this user's PIN another
            # way. That PIN protects nothing: keys are stored again, under
            # the new PIN, whenever a user is set up.
            scratch = self._path.with_name(self._path.name + ".tmp")
            self._write(scratch, "w", list(self._rows.items()), header=True)
            os.replace(scratch, self._path)
        else:
            new_file = not self._path.exists()
            self._write(self._path, "a", [(user_id, (pin, source))], header=new_file)

    @staticmethod
    def _write(
        path: Path, mode: str, rows: list[tuple[str, tuple[str, str]]], header: bool
    ) -> None:
        flags = os.O_WRONLY | os.O_CREAT | (os.O_APPEND if mode == "a" else os.O_TRUNC)
        fd = os.open(path, flags, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
            os.chmod(path, 0o600)
            writer = csv.writer(handle)
            if header:
                writer.writerow(_HANDOFF_COLUMNS)
            for user_id, (pin, source) in rows:
                writer.writerow([user_id, pin, source])
            handle.flush()
            os.fsync(handle.fileno())


class GeneratedPins(_HandoffPins):
    """A random PIN per user, written to the handoff file.

    PINs are digits, ``length`` long, four by default. Four is the only
    length the X apps accept, so another length needs ``PinPolicy.SDK``.

    A user who already has a random PIN on file keeps it, so a rerun uses
    the PIN the first run wrote down.
    """

    def __init__(self, path: Path, length: int = X_APP_PIN_LENGTH) -> None:
        if length < MIN_PIN_LENGTH:
            raise PinError(f"the PIN length must be at least {MIN_PIN_LENGTH}")
        super().__init__(path)
        self._length = length

    def _kept(self, user_id: str) -> Optional[str]:
        pin, source = self._rows.get(user_id, (None, ""))
        # A row with no source is from a file written by hand.
        return pin if source in (RANDOM, "") else None

    def _choose(self, user_id: str) -> tuple[str, str]:
        while True:
            pin = "".join(str(secrets.randbelow(10)) for _ in range(self._length))
            try:
                check_pin_strength(pin.encode())
            except PinError:
                continue
            return pin, RANDOM


_HASH_ATTEMPTS = 64


def _user_id_candidates(user_id: str) -> Iterator[tuple[str, str]]:
    yield LAST_FOUR, user_id[-X_APP_PIN_LENGTH:].zfill(X_APP_PIN_LENGTH)
    for end in range(len(user_id) - 1, X_APP_PIN_LENGTH - 1, -1):
        yield EARLIER_DIGITS, user_id[end - X_APP_PIN_LENGTH : end]
    for attempt in range(_HASH_ATTEMPTS):
        digest = hashlib.sha256(f"xchat-key-setup:pin:v1:{user_id}:{attempt}".encode()).digest()
        number = int.from_bytes(digest, "big") % 10**X_APP_PIN_LENGTH
        yield HASHED, f"{number:0{X_APP_PIN_LENGTH}d}"


def pin_from_user_id(user_id: str) -> tuple[str, str]:
    """A four-digit PIN derived from ``user_id``, and the rule that gave it.

    The same id always gives the same PIN. The rules are tried in order and
    the first usable PIN wins:

    1. ``last-four``: the last four digits of the id, padded on the left
       with zeros when the id is shorter (``42`` gives ``0042``).
    2. ``earlier-digits``: the four digits that end one place earlier, then
       two places earlier, and so on to the start of the id
       (``1000006789`` gives ``0678``).
    3. ``hashed``: for an id with no usable four digits in a row (``1111``,
       ``123``): SHA-256 of ``xchat-key-setup:pin:v1:<id>:<n>`` for
       ``n = 0, 1, ...``, read as a number, modulo 10000.

    Rule 1 alone fails for the 24 four-digit PINs the Chat XDK refuses: ten
    of one repeated digit (``0000``, ``1111``, ...), seven ascending runs
    (``0123`` to ``6789``) and seven descending runs (``9876`` to ``3210``).

    **A PIN derived from a user id is guessable.** A user id is public, so
    anyone who knows this rule knows the PIN.
    """
    if not (user_id.isascii() and user_id.isdigit()):
        raise PinError(f"user id {user_id!r} is not a number, so no PIN can be derived from it")
    for rule, pin in _user_id_candidates(user_id):
        try:
            check_pin(pin.encode(), PinPolicy.X_APP)
        except PinError:
            continue
        return pin, rule
    raise PinError(f"no usable PIN could be derived from user id {user_id}")


class UserIdPins(_HandoffPins):
    """A PIN derived from each user id: its last four digits, or the
    fallback ``pin_from_user_id`` describes when those are not a usable PIN.

    **These PINs are guessable.** A user id is public, so the PIN keeps the
    keys from nobody who can reach the account's Juicebox backup. Use this
    only when that is acceptable, and have each user change the PIN after
    the first unlock.

    The PIN depends on the user id alone, never on what an earlier run left
    in the handoff file. The PINs are written to that file too; its
    ``source`` column shows which rule gave each one.
    """

    def _kept(self, user_id: str) -> Optional[str]:
        return None

    def _choose(self, user_id: str) -> tuple[str, str]:
        return pin_from_user_id(user_id)

    def _preview(self, user_id: str) -> Optional[str]:
        return pin_from_user_id(user_id)[0]

    def rule_for(self, user_id: str) -> str:
        """Which rule gives this user's PIN: ``last-four``,
        ``earlier-digits`` or ``hashed``."""
        return pin_from_user_id(user_id)[1]


@dataclass
class PinCheck:
    """What ``check_pins`` found. Neither field holds a PIN."""

    #: user id to the reason its PIN cannot be used.
    unusable: dict[str, str] = field(default_factory=dict)
    #: users the source has no PIN for.
    missing: list[str] = field(default_factory=list)


def check_pins(
    provider: PinProvider, user_ids: Iterable[str], policy: PinPolicy = PinPolicy.X_APP
) -> PinCheck:
    """Check every user's PIN before a run, changing nothing."""
    result = PinCheck()
    for user_id in user_ids:
        try:
            provider.check(user_id, policy)
        except PinMissing:
            result.missing.append(user_id)
        except PinError as err:
            result.unusable[user_id] = str(err)
    return result
