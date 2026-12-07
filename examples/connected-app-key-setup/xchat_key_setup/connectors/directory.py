"""An example connector: one file per user in a directory you control.

It shows the whole connector contract in a few lines, and is a starting
point for a connector to your own secret manager, HSM or database: replace
the file write in ``store`` and the file read in ``verify`` with your
store's put and get.

The file holds the private keys unencrypted (base64 of ``export_keys()``,
mode 0600). Use it as shipped only where the directory itself is protected,
such as an encrypted volume.
"""

from __future__ import annotations

import base64
import os
from pathlib import Path

from .base import ConnectorError, KeyMaterial, KeyStorageConnector


class DirectoryConnector(KeyStorageConnector):
    name = "directory"

    def __init__(self, root: str | os.PathLike[str]) -> None:
        if not str(root):
            raise ConnectorError("the directory connector needs a path: directory:/path/to/keys")
        self._root = Path(root)

    def _path(self, key: KeyMaterial) -> Path:
        # One secret per account and key version, so a later key never
        # overwrites the one it replaces.
        return self._root / f"{key.user_id}.{key.public_key_version}.key"

    def preflight(self) -> None:
        # Changes nothing, so a dry run can call it: the directory is created
        # on the first store.
        existing = self._root
        while not existing.exists() and existing != existing.parent:
            existing = existing.parent
        if not existing.is_dir() or not os.access(existing, os.W_OK | os.X_OK):
            raise ConnectorError(f"{self._root} is not a writable directory")

    def _ensure_root(self) -> None:
        if not self._root.is_dir():
            self._root.mkdir(parents=True)
            os.chmod(self._root, 0o700)

    def _read(self, key: KeyMaterial) -> bytearray:
        try:
            encoded = self._path(key).read_bytes()
            return bytearray(base64.b64decode(encoded.strip(), validate=True))
        except (OSError, ValueError):
            raise ConnectorError(f"{self._path(key)} could not be read") from None

    def store(self, key: KeyMaterial) -> None:
        path = self._path(key)
        if path.exists():
            existing = self._read(key)
            try:
                if key.matches(existing):
                    return
            finally:
                existing[:] = bytes(len(existing))
            raise ConnectorError(f"{path} already holds a different key")
        blob = key.export_keys()
        temp = path.with_name(path.name + ".tmp")
        try:
            self._ensure_root()
            fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(base64.b64encode(blob) + b"\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp, path)
        except OSError as err:
            raise ConnectorError(f"cannot write {path}: {err.strerror}") from None
        finally:
            blob[:] = bytes(len(blob))

    def verify(self, key: KeyMaterial) -> None:
        stored = self._read(key)
        try:
            if not key.matches(stored):
                raise ConnectorError(f"{self._path(key)} does not hold the registered key")
        finally:
            stored[:] = bytes(len(stored))
