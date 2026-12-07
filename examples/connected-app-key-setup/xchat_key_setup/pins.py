"""Where each user's Juicebox PIN comes from.

The PIN protects the private keys in Juicebox, and the user needs it to
unlock X Chat in an X app. A provider must return the same PIN for a user on
every call, a rerun included: a PIN that changed between storing the keys and
handing the PIN over would lock the user out.

PINs are returned as ``bytearray`` so callers can zero them. Nothing in this
module logs a PIN or puts one in an error.
"""

from __future__ import annotations

import abc
import csv
import os
import secrets
from pathlib import Path

MIN_PIN_LENGTH = 4


class PinError(Exception):
    """No usable PIN for a user."""


def check_pin_strength(pin: bytes) -> None:
    """Reject a PIN the Chat XDK refuses at ``setup``: fewer than four
    characters, one repeated character, or a run of consecutive digits.

    The SDK stays the authority. This check runs earlier, before a public key
    is registered, so a weak PIN fails while nothing has changed yet.
    """
    if len(pin) < MIN_PIN_LENGTH:
        raise PinError(f"the PIN must be at least {MIN_PIN_LENGTH} characters")
    if all(byte == pin[0] for byte in pin):
        raise PinError("the PIN must not be a single repeated character")
    steps = {(b - a) % 256 for a, b in zip(pin, pin[1:])}
    if pin.isdigit() and steps in ({1}, {255}):
        raise PinError("the PIN must not be a sequential run of digits")


class PinProvider(abc.ABC):
    @abc.abstractmethod
    def pin_for(self, user_id: str) -> bytearray:
        """The PIN for ``user_id``: the same one on every call. Raises
        ``PinError`` when there is none."""


def _read_pin_rows(path: Path) -> dict[str, str]:
    with path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames or not {"user_id", "pin"} <= set(reader.fieldnames):
            raise PinError(f"{path.name}: the header row must be user_id,pin")
        return {
            (row.get("user_id") or "").strip(): (row.get("pin") or "").strip()
            for row in reader
            if (row.get("user_id") or "").strip()
        }


class PinFile(PinProvider):
    """PINs you chose, read from a CSV file with ``user_id,pin`` columns."""

    def __init__(self, path: Path) -> None:
        self._path = Path(path)
        self._pins = _read_pin_rows(self._path)

    def pin_for(self, user_id: str) -> bytearray:
        pin = self._pins.get(user_id)
        if not pin:
            raise PinError(f"no PIN for user {user_id} in {self._path.name}")
        return bytearray(pin.encode())


class GeneratedPins(PinProvider):
    """A random PIN per user, appended to a handoff file as it is created.

    The handoff file (CSV, ``user_id,pin``, mode 0600) is how the PINs reach
    you: deliver each PIN to its user over a channel you trust, then delete
    the file. A PIN is written and synced to the file before it is used, and
    a rerun reads it back, so the PIN that protects a user's keys is always
    the one on file.

    PINs are digits, ``length`` long, four by default. Before using another
    length, check the user can enter it where they will unlock X Chat.
    """

    def __init__(self, path: Path, length: int = MIN_PIN_LENGTH) -> None:
        if length < MIN_PIN_LENGTH:
            raise PinError(f"the PIN length must be at least {MIN_PIN_LENGTH}")
        self._path = Path(path)
        self._length = length
        self._pins = _read_pin_rows(self._path) if self._path.exists() else {}

    def pin_for(self, user_id: str) -> bytearray:
        pin = self._pins.get(user_id)
        if pin is None:
            pin = self._generate()
            self._append(user_id, pin)
            self._pins[user_id] = pin
        return bytearray(pin.encode())

    def _generate(self) -> str:
        while True:
            pin = "".join(str(secrets.randbelow(10)) for _ in range(self._length))
            try:
                check_pin_strength(pin.encode())
            except PinError:
                continue
            return pin

    def _append(self, user_id: str, pin: str) -> None:
        new_file = not self._path.exists()
        self._path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self._path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
            os.chmod(self._path, 0o600)
            writer = csv.writer(handle)
            if new_file:
                writer.writerow(["user_id", "pin"])
            writer.writerow([user_id, pin])
            handle.flush()
            os.fsync(handle.fileno())
