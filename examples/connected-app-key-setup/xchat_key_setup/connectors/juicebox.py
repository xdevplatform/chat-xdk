"""The default connector: Juicebox, X Chat's PIN-protected key backup.

``store`` registers the keys with the Juicebox realms under the user's PIN
(``Chat.setup``). ``verify`` then recovers them with the same PIN in a
separate ``Chat`` (``Chat.unlock``) and checks they are the registered key.
After that the user can unlock X Chat in an X app with the PIN.
"""

from __future__ import annotations

import time
from typing import Callable

from chat_xdk import Chat, ChatXdkError, InvalidPinError

from ..pins import PinError, PinProvider, check_pin_strength
from .base import ConnectorError, KeyMaterial, KeyStorageConnector


def _zero(buffer: bytearray) -> None:
    buffer[:] = bytes(len(buffer))


class JuiceboxConnector(KeyStorageConnector):
    name = "juicebox"

    def __init__(
        self,
        pins: PinProvider,
        *,
        chat_factory: Callable[..., Chat] = Chat,
        min_interval: float = 2.5,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        """``min_interval`` is the least time between two realm round trips.
        The realms limit each egress IP to about 30 unlocks a minute; the
        default keeps a run under that."""
        self._pins = pins
        self._chat_factory = chat_factory
        self._min_interval = min_interval
        self._clock = clock
        self._sleep = sleep
        self._last_call: float | None = None

    def _pace(self) -> None:
        now = self._clock()
        if self._last_call is not None:
            wait = self._min_interval - (now - self._last_call)
            if wait > 0:
                self._sleep(wait)
                now = self._clock()
        self._last_call = now

    def _pin(self, user_id: str) -> bytearray:
        try:
            pin = self._pins.pin_for(user_id)
            check_pin_strength(pin)
        except PinError as err:
            raise ConnectorError(str(err)) from None
        return pin

    def prepare(self, user_id: str) -> None:
        _zero(self._pin(user_id))

    def store(self, key: KeyMaterial) -> None:
        config = key.juicebox_config_json()
        pin = self._pin(key.user_id)
        try:
            key.chat.update_config(config)
            self._pace()
            key.chat.setup(pin)
        except ChatXdkError as err:
            raise ConnectorError(f"Juicebox setup failed: {err}") from None
        finally:
            _zero(pin)

    def verify(self, key: KeyMaterial) -> None:
        config = key.juicebox_config_json()
        pin = self._pin(key.user_id)
        try:
            recovered = self._chat_factory(config)
        except ChatXdkError as err:
            _zero(pin)
            raise ConnectorError(f"Juicebox config rejected: {err}") from None
        try:
            self._pace()
            recovered.unlock(pin)
            if not recovered.matches_registered_key(key.public_key):
                raise ConnectorError("Juicebox returned keys that are not the registered key")
        except InvalidPinError as err:
            # A wrong guess spends the account's small, non-renewable budget,
            # so this is reported and never retried here.
            remaining = getattr(err, "guesses_remaining", None)
            raise ConnectorError(
                f"Juicebox rejected the PIN on read-back (guesses remaining: {remaining})"
            ) from None
        except ChatXdkError as err:
            raise ConnectorError(f"Juicebox read-back failed: {err}") from None
        finally:
            _zero(pin)
            recovered.lock()
