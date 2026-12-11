"""Server-side key custody with the Python binding: unlock, export, re-import, decrypt.

The flow an archiving or compliance service runs for each account it holds keys
for (third-party integrations acting on a user's behalf should use Connected
Apps instead so the user's private keys and PIN are never shared):

1. Unlock the account's keys once with its X Chat PIN (Juicebox).
2. Export the private-key blob and store it in a KMS, HSM or secrets manager,
   keyed by user ID and public_key_version. Discard the PIN.
3. Workers import the blob into a fresh `Chat` and decrypt conversation keys
   and messages with it, without calling Juicebox again.

Modes::

    python unlock_export_decrypt.py --self-test
        Runs fully offline with synthetic keys generated at runtime: checks the
        PIN-unlock entry point, exports a key blob, re-imports it into a fresh
        worker, unwraps a conversation key and decrypts a test message.

    CHAT_JUICEBOX_CONFIG_JSON='...' python unlock_export_decrypt.py export --out keys.blob
        Local key-export utility. The account owner runs it on their own
        machine: it prompts for the PIN, unlocks, and writes only the key blob
        (mode 0600). The PIN never leaves that machine; only the blob is
        handed to the service.

    CHAT_USER_ID=... CHAT_SIGNING_KEY_VERSION=... python unlock_export_decrypt.py decrypt --keys keys.blob
        Worker side: imports a blob and decrypts CHAT_EVENT_B64 with
        CHAT_CONVERSATION_KEY_B64 / CHAT_CONVERSATION_KEY_VERSION, or, without
        an event, encrypts and decrypts a probe message to itself.

    CHAT_JUICEBOX_CONFIG_JSON='...' python unlock_export_decrypt.py live
        Unlock with the PIN, export, re-import and decrypt in one process.

The PIN is read with a hidden prompt (or CHAT_PIN, for automation). Nothing
here prints, logs or stores the PIN or private key bytes. A wrong PIN is never
retried: Juicebox allows a small, fixed number of guesses and a locked account
can't be unlocked again.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import os
import platform
import sys
from typing import Optional

import chat_xdk
from chat_xdk import (
    Chat,
    ConversationKeyChangeParams,
    DecryptEventParams,
    EncryptMessageParams,
    ImportKeysParams,
    InvalidPinError,
    InvalidStateError,
    SetIdentityParams,
)

PLATFORM = f"{sys.platform}/{platform.machine()}"


class FlowError(Exception):
    """A step of the flow failed; the message never carries key material."""


def zero(buf: Optional[bytearray]) -> None:
    """Overwrite a mutable buffer that held a PIN or key bytes."""
    if buf is not None:
        for i in range(len(buf)):
            buf[i] = 0


def message_text(event: dict) -> Optional[str]:
    """The text of a decrypted message event, or None for another event type."""
    if event.get("type") != "Message":
        return None
    content = event.get("content") or {}
    return content.get("text")


# ---------------------------------------------------------------------------
# Building blocks a service reuses
# ---------------------------------------------------------------------------


def unlock_and_export(juicebox_config_json: str, pin: bytearray) -> bytearray:
    """Unlock an account's keys with its PIN and return the exported key blob.

    Call once per account, not per request. On a wrong PIN this raises
    FlowError with the guesses Juicebox says are left; don't retry it
    automatically.
    """
    chat = Chat(juicebox_config_json)
    try:
        chat.unlock(pin)
    except InvalidPinError as err:
        left = getattr(err, "guesses_remaining", None)
        if left is None:
            raise FlowError("invalid PIN") from None
        if left == 0:
            raise FlowError("invalid PIN: no guesses left, the stored keys are locked") from None
        raise FlowError(f"invalid PIN ({left} guesses remaining)") from None
    try:
        return chat.export_keys()
    finally:
        chat.lock()


def worker_from_blob(blob: bytes, user_id: str, signing_key_version: str) -> Chat:
    """A Chat that signs and decrypts as user_id with an exported key blob."""
    worker = Chat()
    worker.import_keys(ImportKeysParams(bytes(blob), signing_key_version=signing_key_version))
    worker.set_identity(SetIdentityParams(user_id, signing_key_version))
    worker.set_cache_keys(True)
    return worker


def probe_worker(worker: Chat, user_id: str, signing_key_version: str) -> None:
    """Encrypt a message to the worker's own identity and decrypt it again."""
    keys = worker.get_public_keys()
    prepared = worker.prepare_conversation_key_change(
        ConversationKeyChangeParams(
            [
                {
                    "user_id": user_id,
                    "identity_public_key": keys.identity,
                    "public_key_version": signing_key_version,
                }
            ],
            conversation_id=f"{user_id}:{user_id}",
        )
    )
    probe = "re-imported worker probe"
    payload = worker.encrypt_message(
        EncryptMessageParams(
            prepared["conversation_id"],
            probe,
            conversation_key=prepared["conversation_key"],
            conversation_key_version=prepared["conversation_key_version"],
        )
    )
    worker.set_reject_unverified(False)
    event = worker.decrypt_event(
        DecryptEventParams(
            payload.event_b64,
            {prepared["conversation_key_version"]: prepared["conversation_key"]},
        )
    )
    if message_text(event) != probe:
        raise FlowError(f"unexpected probe event type {event.get('type')!r}")


def decrypt_external_event(worker: Chat) -> str:
    """Decrypt CHAT_EVENT_B64 with the conversation key given in the environment."""
    event_b64 = os.environ["CHAT_EVENT_B64"]
    key_b64 = os.environ.get("CHAT_CONVERSATION_KEY_B64", "")
    key_version = os.environ.get("CHAT_CONVERSATION_KEY_VERSION", "")
    if not key_b64 or not key_version:
        raise FlowError(
            "set CHAT_CONVERSATION_KEY_B64 and CHAT_CONVERSATION_KEY_VERSION alongside CHAT_EVENT_B64"
        )
    conv_key = bytearray(base64.b64decode(key_b64))
    try:
        worker.set_reject_unverified(False)
        event = worker.decrypt_event(DecryptEventParams(event_b64, {key_version: bytes(conv_key)}))
    finally:
        zero(conv_key)
    text = message_text(event)
    if text is None:
        raise FlowError(f"event is {event.get('type')!r}, not Message")
    return text


# ---------------------------------------------------------------------------
# Modes
# ---------------------------------------------------------------------------


def run_self_test(out=sys.stdout) -> None:
    """Offline: the unlock -> export -> re-import -> decrypt flow on synthetic keys."""
    archiver_id, sender_id, key_version = "8001", "8002", "1"
    text = "Compliance archive test message - verified on re-imported worker"

    # 1. The PIN-unlock entry point refuses to run without a Juicebox config.
    pin = bytearray(b"0000")
    try:
        Chat().unlock(pin)
    except InvalidStateError:
        pass
    else:
        raise FlowError("expected unlock without a Juicebox config to fail")
    finally:
        zero(pin)

    # 2. A synthetic archiver identity exports its key blob, as it would once
    #    after unlock(pin).
    unlocked = Chat()
    archiver_reg = unlocked.generate_keypairs().public_key
    blob = unlocked.export_keys()
    unlocked.lock()

    try:
        # 3. A fresh worker imports the blob.
        worker = worker_from_blob(blob, archiver_id, key_version)

        # 4. A synthetic sender wraps a conversation key to the archiver and
        #    encrypts a message.
        sender = Chat()
        sender_reg = sender.generate_keypairs().public_key
        sender.set_identity(SetIdentityParams(sender_id, key_version))
        sender.set_cache_keys(True)
        prepared = sender.prepare_conversation_key_change(
            ConversationKeyChangeParams(
                [
                    {"user_id": sender_id, "identity_public_key": sender_reg.public_key, "public_key_version": key_version},
                    {"user_id": archiver_id, "identity_public_key": archiver_reg.public_key, "public_key_version": key_version},
                ]
            )
        )
        wrapped = next(
            (p["encrypted_conversation_key"] for p in prepared["conversation_participant_keys"] if p["user_id"] == archiver_id),
            None,
        )
        if wrapped is None:
            raise FlowError("missing wrapped conversation key for the archiver")
        payload = sender.encrypt_message(EncryptMessageParams(prepared["conversation_id"], text))

        # 5. The worker unwraps the conversation key, learns the sender's public
        #    keys, and decrypts and verifies the message.
        conv_key = worker.decrypt_conversation_key(wrapped)
        if conv_key != prepared["conversation_key"]:
            raise FlowError("unwrapped conversation key mismatch")
        worker.add_public_keys(
            {
                sender_id: [
                    {
                        "public_key_version": key_version,
                        "public_key": sender_reg.public_key,
                        "signing_public_key": sender_reg.signing_public_key,
                        "identity_public_key_signature": sender_reg.identity_public_key_signature,
                    }
                ]
            }
        )
        event = worker.decrypt_event(
            DecryptEventParams(payload.event_b64, {prepared["conversation_key_version"]: conv_key})
        )
        if message_text(event) != text or not event.get("verified"):
            raise FlowError(f"decrypted message mismatch (type {event.get('type')!r})")

        # The worker can also sign and decrypt as the archiver on its own.
        probe_worker(worker, archiver_id, key_version)
        size = len(blob)
    finally:
        zero(blob)

    print(
        f"self-test passed ({PLATFORM}, chatxdk {chat_xdk.__version__}): exported {size}-byte blob, "
        f"re-imported, verified and decrypted message {payload.message_id}",
        file=out,
    )


def read_pin() -> bytearray:
    pin = os.environ.get("CHAT_PIN")
    if pin is None:
        pin = getpass.getpass("X Chat PIN: ")
    if not pin:
        raise FlowError("no PIN given")
    return bytearray(pin.encode())


def juicebox_config() -> str:
    config = os.environ.get("CHAT_JUICEBOX_CONFIG_JSON", "")
    if not config:
        raise FlowError(
            "set CHAT_JUICEBOX_CONFIG_JSON (the juicebox_config of GET /2/users/{id}/public_keys)"
        )
    return config


def identity_env() -> tuple[str, str]:
    user_id = os.environ.get("CHAT_USER_ID", "")
    version = os.environ.get("CHAT_SIGNING_KEY_VERSION", "")
    if not user_id or not version:
        raise FlowError("set CHAT_USER_ID and CHAT_SIGNING_KEY_VERSION (the account's public_key_version)")
    return user_id, version


def run_export(out_path: str, out=sys.stdout) -> None:
    """Local utility: PIN in, key blob file out. Only the blob leaves the machine."""
    config = juicebox_config()
    pin = read_pin()
    try:
        blob = unlock_and_export(config, pin)
    finally:
        zero(pin)
    try:
        fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(blob)
        size = len(blob)
    finally:
        zero(blob)
    print(f"wrote {size}-byte key blob to {out_path} (mode 0600); hand over this file, never the PIN", file=out)


def run_decrypt(keys_path: str, out=sys.stdout) -> None:
    """Worker side: import a blob file and decrypt."""
    user_id, version = identity_env()
    with open(keys_path, "rb") as f:
        blob = bytearray(f.read())
    try:
        worker = worker_from_blob(blob, user_id, version)
    finally:
        zero(blob)
    if os.environ.get("CHAT_EVENT_B64"):
        print(f"decrypted message ({PLATFORM}): {decrypt_external_event(worker)!r}", file=out)
    else:
        probe_worker(worker, user_id, version)
        print(f"imported key blob and decrypted a probe message ({PLATFORM})", file=out)


def run_live(out=sys.stdout) -> None:
    """Unlock with the PIN, export, re-import into a worker, and decrypt."""
    config = juicebox_config()
    user_id, version = identity_env()
    pin = read_pin()
    try:
        blob = unlock_and_export(config, pin)
    finally:
        zero(pin)
    try:
        worker = worker_from_blob(blob, user_id, version)
        size = len(blob)
    finally:
        zero(blob)
    if os.environ.get("CHAT_EVENT_B64"):
        print(f"decrypted message ({PLATFORM}): {decrypt_external_event(worker)!r}", file=out)
    else:
        probe_worker(worker, user_id, version)
        print(f"live unlock + export + re-import + decrypt passed ({PLATFORM}): exported {size}-byte blob", file=out)


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--self-test", action="store_true", help="run the offline synthetic check")
    sub = parser.add_subparsers(dest="mode")
    exp = sub.add_parser("export", help="unlock with the PIN and write the key blob to a file")
    exp.add_argument("--out", required=True, help="path to write the blob to (must not exist)")
    dec = sub.add_parser("decrypt", help="import a key blob file and decrypt")
    dec.add_argument("--keys", required=True, help="path of an exported key blob")
    sub.add_parser("live", help="unlock, export, re-import and decrypt in one process")
    args = parser.parse_args(argv)

    try:
        if args.self_test or args.mode is None:
            run_self_test()
        elif args.mode == "export":
            run_export(args.out)
        elif args.mode == "decrypt":
            run_decrypt(args.keys)
        else:
            run_live()
    except (FlowError, chat_xdk.ChatXdkError, OSError) as err:
        print(f"error: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
