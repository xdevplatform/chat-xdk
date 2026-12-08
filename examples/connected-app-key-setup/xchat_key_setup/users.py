"""Read the list of connected users and their tokens.

Two formats, chosen by file extension:

- CSV (``.csv``) with a header row. Columns: ``user_id`` and either
  ``access_token`` (OAuth 2.0) or ``oauth_token`` and ``oauth_token_secret``
  (OAuth 1.0a).
- JSON Lines (``.jsonl``): one object per line with the same field names.

Errors name the line and the field, never a value from the file.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any, Iterator

from .x_api import UserCredential

_FIELDS = ("user_id", "access_token", "oauth_token", "oauth_token_secret")


class UserFileError(Exception):
    """The users file could not be read as a list of users."""


def _rows(path: Path) -> Iterator[tuple[int, dict[str, Any]]]:
    if path.suffix.lower() == ".jsonl":
        with path.open(encoding="utf-8") as handle:
            for number, line in enumerate(handle, start=1):
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                except ValueError:
                    raise UserFileError(f"{path.name} line {number}: not valid JSON") from None
                if not isinstance(row, dict):
                    raise UserFileError(f"{path.name} line {number}: expected a JSON object")
                yield number, row
        return
    with path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames or "user_id" not in reader.fieldnames:
            raise UserFileError(f"{path.name}: the header row must include a user_id column")
        for row in reader:
            yield reader.line_num, row


def load_users(path: Path) -> list[UserCredential]:
    """The users in ``path``, in file order. A user listed twice is an error:
    two rows for one account would mean two tokens to choose between."""
    users: list[UserCredential] = []
    seen: set[str] = set()
    for number, row in _rows(Path(path)):
        values = {name: str(row.get(name) or "").strip() for name in _FIELDS}
        user_id = values["user_id"]
        if not user_id:
            raise UserFileError(f"{Path(path).name} line {number}: user_id is empty")
        if user_id in seen:
            raise UserFileError(f"{Path(path).name} line {number}: user {user_id} is listed twice")
        seen.add(user_id)
        try:
            users.append(
                UserCredential(
                    user_id=user_id,
                    access_token=values["access_token"] or None,
                    oauth_token=values["oauth_token"] or None,
                    oauth_token_secret=values["oauth_token_secret"] or None,
                )
            )
        except ValueError as err:
            raise UserFileError(f"{Path(path).name} line {number}: {err}") from None
    if not users:
        raise UserFileError(f"{Path(path).name}: no users found")
    return users
