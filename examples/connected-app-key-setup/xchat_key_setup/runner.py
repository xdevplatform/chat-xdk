"""The per-user key-setup flow.

For each connected user:

1. Read the account's public keys with the user's token.
2. If it has keys, leave the account alone.
3. If it has none: generate a key pair, save the private keys locally,
   register the public key, read the account back to confirm it, store the
   private keys with every connector, verify each stored copy, and only then
   delete the local copy.

Every step is repeatable. A run that stops part way leaves the private keys
in the state directory, and the next run continues with the same keys: it
re-sends the same registration if the account still has none, or goes
straight to storage if the registration had applied.
"""

from __future__ import annotations

import contextlib
import enum
import json
import logging
import os
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Optional, Sequence

from chat_xdk import Chat, ChatXdkError, ImportKeysParams

from .connectors.base import ConnectorError, KeyMaterial, KeyStorageConnector
from .state import COMPLETE, StateError, StateStore
from .x_api import RateLimited, UserCredential, XApiClient, XApiError


class Status(str, enum.Enum):
    SET_UP = "set_up"
    ALREADY_HAS_KEYS = "already_has_keys"
    WOULD_SET_UP = "would_set_up"
    WOULD_RESUME = "would_resume"
    RATE_LIMITED = "rate_limited"
    CONFLICT = "conflict"
    FAILED = "failed"
    NOT_PROCESSED = "not_processed"


#: Statuses that need the operator: rerun, or look at the account.
NEEDS_ATTENTION = frozenset(
    {Status.RATE_LIMITED, Status.CONFLICT, Status.FAILED, Status.NOT_PROCESSED}
)


@dataclass
class UserResult:
    user_id: str
    status: Status
    #: The step that failed: lookup, prepare, generate, register, confirm or
    #: store:<connector>.
    stage: Optional[str] = None
    detail: Optional[str] = None
    public_key_version: Optional[str] = None
    stored_in: list[str] = field(default_factory=list)
    #: Whether the account's record lists ``client_app_id`` under
    #: ``connected_apps``; ``None`` when no app id was given or no record read.
    connected_app_listed: Optional[bool] = None
    #: Whether this user's private keys are still in the state directory.
    local_key_pending: bool = False


class _StageError(Exception):
    def __init__(self, stage: str, detail: str) -> None:
        super().__init__(detail)
        self.stage = stage
        self.detail = detail


def _registration_body(chat: Chat) -> dict[str, Any]:
    """Generate a key pair in ``chat`` and return the registration request
    body. It holds public keys and signatures only, so it is safe to persist
    and to send again."""
    registered = chat.generate_keypairs().public_key
    public_key = {
        "public_key": registered.public_key,
        "signing_public_key": registered.signing_public_key,
        "identity_public_key_signature": registered.identity_public_key_signature,
        "signing_public_key_signature": registered.signing_public_key_signature,
        "public_key_fingerprint": registered.public_key_fingerprint,
        "registration_method": registered.registration_method,
    }
    return {"public_key": {k: v for k, v in public_key.items() if v is not None}}


def _zero(buffer: bytearray) -> None:
    buffer[:] = bytes(len(buffer))


class KeySetupRunner:
    def __init__(
        self,
        *,
        api: XApiClient,
        state: StateStore,
        connectors: Sequence[KeyStorageConnector],
        dry_run: bool = False,
        client_app_id: Optional[str] = None,
        chat_factory: Callable[..., Chat] = Chat,
        confirm_attempts: int = 3,
        confirm_delay: float = 2.0,
        stop_after_rate_limits: int = 3,
        sleep: Callable[[float], None] = time.sleep,
        logger: Optional[logging.Logger] = None,
    ) -> None:
        if not connectors:
            raise ValueError("at least one key-storage connector is required")
        self._api = api
        self._state = state
        self._connectors = list(connectors)
        self._dry_run = dry_run
        self._client_app_id = str(client_app_id) if client_app_id else None
        self._chat_factory = chat_factory
        self._confirm_attempts = confirm_attempts
        self._confirm_delay = confirm_delay
        self._stop_after_rate_limits = stop_after_rate_limits
        self._sleep = sleep
        self._log = logger or logging.getLogger("xchat_key_setup")

    def run(self, users: Iterable[UserCredential]) -> list[UserResult]:
        """Process ``users`` in order and return one result per user.

        One user's failure never stops the others. The run does stop early
        when registration is rate limited for ``stop_after_rate_limits``
        users in a row: the limit is then not one user's, and going on would
        only leave more private keys waiting on disk. The users after that
        point are reported as ``not_processed``.
        """
        users = list(users)
        results: list[UserResult] = []
        # A dry run only reads, so it takes no lock and creates nothing.
        with contextlib.nullcontext() if self._dry_run else self._state.lock():
            for connector in self._connectors:
                connector.preflight()
            rate_limited_in_a_row = 0
            for index, credential in enumerate(users):
                result = self._process_safely(credential)
                results.append(result)
                self._log_result(result)
                if result.status is Status.RATE_LIMITED:
                    rate_limited_in_a_row += 1
                else:
                    rate_limited_in_a_row = 0
                if rate_limited_in_a_row >= self._stop_after_rate_limits > 0:
                    remaining = users[index + 1 :]
                    self._log.error(
                        "registration was rate limited for %d users in a row; stopping. "
                        "%d users were not processed. Rerun after the limit resets.",
                        rate_limited_in_a_row,
                        len(remaining),
                    )
                    results.extend(
                        UserResult(
                            user_id=c.user_id,
                            status=Status.NOT_PROCESSED,
                            detail="the run stopped early on rate limits",
                            local_key_pending=self._state.has_key(c.user_id),
                        )
                        for c in remaining
                    )
                    break
        return results

    def _process_safely(self, credential: UserCredential) -> UserResult:
        user_id = credential.user_id
        try:
            result = self._process(credential)
        except _StageError as err:
            result = UserResult(
                user_id=user_id, status=Status.FAILED, stage=err.stage, detail=err.detail
            )
        except (StateError, ConnectorError, ChatXdkError, XApiError) as err:
            result = UserResult(user_id=user_id, status=Status.FAILED, detail=str(err))
        except Exception as err:  # noqa: BLE001 - one user's failure must not stop the run
            result = UserResult(
                user_id=user_id,
                status=Status.FAILED,
                detail=f"unexpected {type(err).__name__}",
            )
            self._log.debug("user %s: unexpected error", user_id, exc_info=True)
        result.local_key_pending = self._state.has_key(user_id)
        return result

    def _process(self, credential: UserCredential) -> UserResult:
        user_id = credential.user_id
        try:
            records = self._api.get_public_keys(credential)
        except XApiError as err:
            raise _StageError("lookup", str(err)) from None

        has_local_key = self._state.has_key(user_id)
        local = self._state.load(user_id)

        if records:
            listed = self._app_listed(records)
            if not has_local_key:
                version = _latest_version(records)
                ours = (
                    local is not None
                    and local.status == COMPLETE
                    and local.public_key_version == version
                )
                return UserResult(
                    user_id=user_id,
                    status=Status.ALREADY_HAS_KEYS,
                    public_key_version=version,
                    stored_in=list(local.stored_in) if ours and local else [],
                    connected_app_listed=listed,
                    detail="set up by an earlier run" if ours else None,
                )
            # A pending local key and keys on the account: an earlier run
            # registered this key and stopped before storing it, or the
            # account got other keys in the meantime.
            chat = self._load_local_key(user_id)
            try:
                record = _matching_record(chat, records)
                if record is None:
                    return UserResult(
                        user_id=user_id,
                        status=Status.CONFLICT,
                        public_key_version=_latest_version(records),
                        connected_app_listed=listed,
                        detail=(
                            "the account has public keys that are not the pending local key "
                            f"({self._state.key_path(user_id)}). Nothing was changed. The "
                            "pending key is not registered: delete that file once you have "
                            "confirmed the account's keys are the owner's."
                        ),
                    )
                if self._dry_run:
                    return UserResult(
                        user_id=user_id,
                        status=Status.WOULD_RESUME,
                        public_key_version=str(record["public_key_version"]),
                        connected_app_listed=listed,
                        detail="registered by an earlier run; storage is still to do",
                    )
                return self._store_and_finish(credential, chat, record)
            finally:
                chat.lock()

        # The registration an earlier run saved with the pending key, if any.
        saved = local.registration if has_local_key and local is not None else None
        resumable = bool(saved)
        if self._dry_run:
            return UserResult(
                user_id=user_id,
                status=Status.WOULD_RESUME if resumable else Status.WOULD_SET_UP,
                detail=(
                    "keys generated by an earlier run are waiting to be registered"
                    if resumable
                    else "no public keys on the account"
                ),
            )

        for connector in self._connectors:
            try:
                connector.prepare(user_id)
            except ConnectorError as err:
                raise _StageError("prepare", f"{connector.name}: {err}") from None

        if saved:
            chat = self._load_local_key(user_id)
            registration = saved
            self._log.info("user %s: resuming with the key pair an earlier run generated", user_id)
        else:
            if has_local_key:
                # No progress file means registration was never attempted
                # with this key, and the account has no keys: it is unused.
                self._state.discard_key(user_id)
            chat, registration = self._generate(user_id)

        try:
            response: dict[str, Any] = {}
            try:
                response = self._api.add_public_key(credential, registration)
            except RateLimited as limited:
                return UserResult(
                    user_id=user_id,
                    status=Status.RATE_LIMITED,
                    stage="register",
                    detail=_rate_limit_detail(limited),
                )
            except XApiError as err:
                if err.status is not None and err.status < 500:
                    raise _StageError("register", str(err)) from None
                # No answer, or a server error: the registration may have
                # applied. It is never sent twice in one run; the account is
                # read back instead.
                self._log.warning(
                    "user %s: %s; checking whether the registration applied", user_id, err
                )
            record = self._confirm(credential, chat)
            if not record.get("juicebox_config") and response.get("juicebox_config"):
                record = {**record, "juicebox_config": response["juicebox_config"]}
            version = str(record["public_key_version"])
            self._state.mark_registered(user_id, version)
            self._log.info("user %s: public key registered (version %s)", user_id, version)
            return self._store_and_finish(credential, chat, record)
        finally:
            chat.lock()

    def _generate(self, user_id: str) -> tuple[Chat, dict[str, Any]]:
        self._log.info("user %s: no public keys; generating a key pair", user_id)
        try:
            chat = self._chat_factory()
            registration = _registration_body(chat)
            private_keys = chat.export_keys()
        except ChatXdkError as err:
            raise _StageError("generate", str(err)) from None
        try:
            # Saved before the registration request, so a failure after it
            # never loses the only copy of the private keys.
            self._state.save_pending(user_id, private_keys, registration)
        finally:
            _zero(private_keys)
        return chat, registration

    def _load_local_key(self, user_id: str) -> Chat:
        private_keys = self._state.read_key(user_id)
        try:
            chat = self._chat_factory()
            chat.import_keys(ImportKeysParams(bytes(private_keys)))
            return chat
        except ChatXdkError:
            raise StateError(
                f"{self._state.key_path(user_id)} does not hold a key blob the SDK accepts"
            ) from None
        finally:
            _zero(private_keys)

    def _confirm(self, credential: UserCredential, chat: Chat) -> dict[str, Any]:
        """Read the account back until the key just registered is on it. The
        record it returns carries the key version and the Juicebox config."""
        for attempt in range(self._confirm_attempts):
            if attempt:
                self._sleep(self._confirm_delay)
            try:
                records = self._api.get_public_keys(credential)
            except XApiError as err:
                raise _StageError("confirm", str(err)) from None
            record = _matching_record(chat, records)
            if record is not None:
                return record
        raise _StageError(
            "confirm",
            "the registered key is not on the account yet; rerun to continue with the same key",
        )

    def _store_and_finish(
        self, credential: UserCredential, chat: Chat, record: dict[str, Any]
    ) -> UserResult:
        user_id = credential.user_id
        version = str(record["public_key_version"])
        key = KeyMaterial(
            user_id=user_id,
            public_key_version=version,
            record=record,
            chat=chat,
            chat_factory=self._chat_factory,
        )
        stored_in: list[str] = []
        for connector in self._connectors:
            try:
                connector.store(key)
                connector.verify(key)
            except ConnectorError as err:
                raise _StageError(f"store:{connector.name}", str(err)) from None
            stored_in.append(connector.name)
            self._log.info("user %s: keys stored in %s and read back", user_id, connector.name)
        self._state.complete(user_id, version, stored_in)
        self._log.info("user %s: local private keys deleted", user_id)
        return UserResult(
            user_id=user_id,
            status=Status.SET_UP,
            public_key_version=version,
            stored_in=stored_in,
            connected_app_listed=self._app_listed([record]),
        )

    def _app_listed(self, records: Sequence[dict[str, Any]]) -> Optional[bool]:
        if not self._client_app_id:
            return None
        return any(
            str(app.get("client_app_id")) == self._client_app_id
            for record in records
            for app in (record.get("connected_apps") or [])
            if isinstance(app, dict)
        )

    def _log_result(self, result: UserResult) -> None:
        user_id = result.user_id
        if result.status is Status.SET_UP:
            self._log.info(
                "user %s: set up (version %s, stored in %s)",
                user_id,
                result.public_key_version,
                ", ".join(result.stored_in),
            )
        elif result.status is Status.ALREADY_HAS_KEYS:
            self._log.info(
                "user %s: already has public keys (version %s%s); left unchanged",
                user_id,
                result.public_key_version,
                f", {result.detail}" if result.detail else "",
            )
        elif result.status in (Status.WOULD_SET_UP, Status.WOULD_RESUME):
            self._log.info("user %s: dry run, %s: %s", user_id, result.status.value, result.detail)
        elif result.status is Status.RATE_LIMITED:
            self._log.warning("user %s: rate limited: %s", user_id, result.detail)
        elif result.status is Status.CONFLICT:
            self._log.error("user %s: conflict: %s", user_id, result.detail)
        elif result.status is Status.FAILED:
            self._log.error(
                "user %s: failed at %s: %s%s",
                user_id,
                result.stage or "an unexpected step",
                result.detail,
                " (private keys kept in the state directory; rerun to continue)"
                if result.local_key_pending
                else "",
            )
        if result.connected_app_listed is False:
            self._log.warning(
                "user %s: the account's connected_apps does not list app %s",
                user_id,
                self._client_app_id,
            )


def _matching_record(chat: Chat, records: Sequence[dict[str, Any]]) -> Optional[dict[str, Any]]:
    """The record whose identity key is the one ``chat`` holds, if any."""
    for record in records:
        public_key = record.get("public_key")
        if not public_key or record.get("public_key_version") is None:
            continue
        try:
            if chat.matches_registered_key(str(public_key)):
                return record
        except ChatXdkError:
            continue
    return None


def _latest_version(records: Sequence[dict[str, Any]]) -> Optional[str]:
    versions = [str(r["public_key_version"]) for r in records if r.get("public_key_version")]
    numeric = [v for v in versions if v.isdigit()]
    if numeric:
        return max(numeric, key=int)
    return versions[-1] if versions else None


def _rate_limit_detail(limited: RateLimited) -> str:
    if limited.reset_epoch is None:
        when = "when the limit resets"
    else:
        reset = datetime.fromtimestamp(limited.reset_epoch, tz=timezone.utc)
        when = f"after {reset.isoformat(timespec='seconds')}"
    return (
        f"public-key registration is rate limited; rerun {when}. "
        "The generated keys are kept and the rerun registers the same ones."
    )


def summarize(results: Sequence[UserResult]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for result in results:
        counts[result.status.value] = counts.get(result.status.value, 0) + 1
    return counts


def write_report(path: Path, results: Sequence[UserResult], *, dry_run: bool) -> None:
    """Write the per-user results as JSON. The report holds no secret."""
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "dry_run": dry_run,
        "summary": summarize(results),
        "users": [{**asdict(result), "status": result.status.value} for result in results],
    }
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)
        handle.write("\n")
