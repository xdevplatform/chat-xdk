"""The key-storage connector interface.

A connector puts one user's new private keys somewhere durable. The runner
calls, for each user it sets up and for each configured connector in order:

1. ``prepare(user_id)`` before any key exists, to fail early while nothing
   has changed;
2. ``store(key)`` after the public key is registered;
3. ``verify(key)`` right after ``store``.

The local copy of the private keys is deleted only after ``verify`` returned
for every connector. If ``store`` or ``verify`` raises, the local copy stays
and the next run calls both again, so ``store`` must be safe to repeat for
the same user and keys.

To write your own connector, subclass ``KeyStorageConnector`` and pass it to
the runner, or name it on the command line as ``--connector module:Class``.
"""

from __future__ import annotations

import abc
import json
from typing import Any, Callable, Mapping

from chat_xdk import Chat, ChatXdkError, ImportKeysParams


class ConnectorError(Exception):
    """A connector could not store or verify a user's keys. The message is
    logged and reported, so it must not contain a secret."""


class KeyMaterial:
    """One user's newly registered keys, as a connector receives them.

    ``chat`` holds the private keys. ``export_keys()`` returns them as the
    opaque blob ``import_keys`` loads; treat it like a root password and zero
    the buffer when done. ``record`` is the user's record from
    ``GET /2/users/{id}/public_keys``, ``juicebox_config`` included.
    """

    def __init__(
        self,
        *,
        user_id: str,
        public_key_version: str,
        record: Mapping[str, Any],
        chat: Chat,
        chat_factory: Callable[..., Chat] = Chat,
    ) -> None:
        self.user_id = user_id
        self.public_key_version = public_key_version
        self.record = record
        self.chat = chat
        self._chat_factory = chat_factory

    def __repr__(self) -> str:
        return (
            f"KeyMaterial(user_id={self.user_id!r}, public_key_version={self.public_key_version!r})"
        )

    @property
    def public_key(self) -> str:
        """The registered identity public key, as the X API returns it."""
        return str(self.record["public_key"])

    def export_keys(self) -> bytearray:
        """The private-key blob. Zero it when done:
        ``blob[:] = bytes(len(blob))``."""
        return self.chat.export_keys()

    def juicebox_config_json(self) -> str:
        """The record's ``juicebox_config`` as the JSON string the SDK takes."""
        config = self.record.get("juicebox_config")
        if not config:
            raise ConnectorError("the public-key record carries no juicebox_config")
        return json.dumps(config)

    def matches(self, private_keys: bytes) -> bool:
        """Whether ``private_keys``, a blob read back from storage, is this
        user's registered key. Use it in ``verify``."""
        probe = self._chat_factory()
        try:
            probe.import_keys(ImportKeysParams(bytes(private_keys)))
            return bool(probe.matches_registered_key(self.public_key))
        except ChatXdkError:
            return False
        finally:
            probe.lock()


class KeyStorageConnector(abc.ABC):
    """Stores users' private keys. See the module docstring for the contract."""

    #: Short name used in logs, the report and the state files.
    name: str = "connector"

    def preflight(self) -> None:
        """Check configuration once, before any user is processed (dry runs
        included). Raise ``ConnectorError`` to stop the run."""

    def prepare(self, user_id: str) -> None:
        """Check that this connector can store keys for ``user_id``, before a
        key pair is generated. Raise ``ConnectorError`` to skip the user with
        nothing changed."""

    @abc.abstractmethod
    def store(self, key: KeyMaterial) -> None:
        """Store the user's private keys. Safe to call again for the same
        user and keys. Raise ``ConnectorError`` on failure."""

    @abc.abstractmethod
    def verify(self, key: KeyMaterial) -> None:
        """Read the stored keys back and confirm they are this user's
        (``key.matches``). Raise ``ConnectorError`` if they cannot be read or
        do not match. Returning means the local copy may be deleted."""
