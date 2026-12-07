"""Local state that makes a run safe to interrupt and repeat.

For each user the tool sets up, the state directory holds:

- ``<user_id>.key``: the new private keys (base64 of ``export_keys()``, mode
  0600). Written before the public key is registered, so a failure after
  registration never loses the only copy. Deleted once every key-storage
  connector confirms it holds the keys.
- ``<user_id>.json``: the public registration body and progress. No secret.

A private-key file with no progress file was written but never registered:
the progress file is written next, and registration only after that.
"""

from __future__ import annotations

import base64
import contextlib
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Optional

try:
    import fcntl
except ImportError:  # Windows: runs are not locked against each other there.
    fcntl = None  # type: ignore[assignment]

PENDING = "pending"
REGISTERED = "registered"
COMPLETE = "complete"


class StateError(Exception):
    """The state directory could not be read or written."""


@dataclass
class UserState:
    user_id: str
    status: str
    registration: Optional[dict[str, Any]] = None
    public_key_version: Optional[str] = None
    stored_in: list[str] = field(default_factory=list)
    updated_at: str = ""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _write_private(path: Path, data: bytes) -> None:
    """Write ``data`` to ``path`` through a 0600 temp file, synced before the
    rename so a crash leaves the old file or the new one, never a partial."""
    temp = path.with_name(path.name + ".tmp")
    with contextlib.suppress(FileNotFoundError):
        temp.unlink()
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            temp.unlink()
        raise
    os.replace(temp, path)


def shred(path: Path) -> None:
    """Overwrite ``path`` with zeros, sync, and delete it.

    Best effort: a copy-on-write or journaling filesystem, an SSD, or a
    backup may still hold the old blocks. Keep the state directory on storage
    you would trust with a private key.
    """
    try:
        size = path.stat().st_size
    except FileNotFoundError:
        return
    with path.open("r+b") as handle:
        handle.write(b"\x00" * size)
        handle.flush()
        os.fsync(handle.fileno())
    path.unlink()


class StateStore:
    def __init__(self, root: Path) -> None:
        self.root = Path(root)

    def prepare(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        os.chmod(self.root, 0o700)

    @contextlib.contextmanager
    def lock(self) -> Iterator[None]:
        """Hold the state directory for one run, so two runs never generate
        keys for the same user at once."""
        self.prepare()
        if fcntl is None:
            yield
            return
        with open(self.root / ".lock", "w") as handle:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                raise StateError(f"another run is using the state directory {self.root}") from None
            try:
                yield
            finally:
                fcntl.flock(handle, fcntl.LOCK_UN)

    def key_path(self, user_id: str) -> Path:
        return self.root / f"{user_id}.key"

    def _record_path(self, user_id: str) -> Path:
        return self.root / f"{user_id}.json"

    def load(self, user_id: str) -> Optional[UserState]:
        try:
            raw = json.loads(self._record_path(user_id).read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        except ValueError:
            raise StateError(f"{self._record_path(user_id)} is not valid JSON") from None
        return UserState(
            user_id=user_id,
            status=str(raw.get("status") or ""),
            registration=raw.get("registration"),
            public_key_version=raw.get("public_key_version"),
            stored_in=list(raw.get("stored_in") or []),
            updated_at=str(raw.get("updated_at") or ""),
        )

    def _save(self, state: UserState) -> None:
        state.updated_at = _now()
        record = {
            "user_id": state.user_id,
            "status": state.status,
            "registration": state.registration,
            "public_key_version": state.public_key_version,
            "stored_in": state.stored_in,
            "updated_at": state.updated_at,
        }
        _write_private(
            self._record_path(state.user_id), (json.dumps(record, indent=2) + "\n").encode()
        )

    def has_key(self, user_id: str) -> bool:
        return self.key_path(user_id).exists()

    def read_key(self, user_id: str) -> bytearray:
        """The user's pending private keys. The caller zeroes the result."""
        try:
            encoded = self.key_path(user_id).read_bytes()
            return bytearray(base64.b64decode(encoded.strip(), validate=True))
        except (OSError, ValueError):
            raise StateError(f"{self.key_path(user_id)} could not be read") from None

    def save_pending(self, user_id: str, private_keys: bytes, registration: dict[str, Any]) -> None:
        """Persist new keys and their public registration body. Call this
        before registering the public key."""
        self.prepare()
        _write_private(self.key_path(user_id), base64.b64encode(private_keys) + b"\n")
        self._save(UserState(user_id=user_id, status=PENDING, registration=registration))

    def mark_registered(self, user_id: str, public_key_version: str) -> None:
        state = self.load(user_id) or UserState(user_id=user_id, status=REGISTERED)
        state.status = REGISTERED
        state.public_key_version = public_key_version
        self._save(state)

    def discard_key(self, user_id: str) -> None:
        shred(self.key_path(user_id))

    def complete(self, user_id: str, public_key_version: str, stored_in: list[str]) -> None:
        """Delete the local private keys and record where they are stored.
        Call this only after every connector verified its copy."""
        shred(self.key_path(user_id))
        self._save(
            UserState(
                user_id=user_id,
                status=COMPLETE,
                public_key_version=public_key_version,
                stored_in=stored_in,
            )
        )

    def pending_key_users(self) -> list[str]:
        """Users whose private keys are still in the state directory."""
        if not self.root.is_dir():
            return []
        return sorted(path.stem for path in self.root.glob("*.key"))
