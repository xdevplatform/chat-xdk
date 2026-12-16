"""
chat-xdk - Python bindings for the X Chat encryption SDK.

Quick Start:
    from chat_xdk import Chat, DecryptEventParams, EncryptMessageParams, SetIdentityParams

    chat = Chat(config_json)  # the X API's Juicebox config; Chat() without one
                              # loads keys with import_keys instead of unlock
    chat.unlock("2580")
    chat.set_identity(SetIdentityParams(my_user_id, signing_key_version))

    # Decrypt webhook events (returns a dict)
    event = chat.decrypt_event(
        DecryptEventParams(event_b64, conversation_keys, signing_keys=signing_keys)
    )
    if event["type"] == "Message":
        print(event["content"]["text"])

    # Encrypt outgoing messages
    payload = chat.encrypt_message(
        EncryptMessageParams(conversation_id, "Hello!",
                             conversation_key=key,
                             conversation_key_version=version)
    )
    # payload.message_id, payload.encoded_message_create_event, payload.signature, etc.
"""

import asyncio as _asyncio
import atexit as _atexit
import base64 as _base64
import heapq as _heapq
import http.client as _http_client
import itertools as _itertools
import os as _os
import socket as _socket
import threading as _threading
import time as _time
import urllib.parse as _urllib_parse
import urllib.request as _urllib_request
from enum import Enum
from typing import Any, Callable, Literal, Mapping, Optional, Sequence, TypedDict, Union

# Python imports the idna codec the first time a host name is resolved. Import
# it here, so it is never mid-import on a request's thread when the process
# forks: the child would wait for that import for good the first time it
# resolved a host name.
import encodings.idna  # noqa: F401

from chat_xdk import _native
from chat_xdk._native import __version__
from chat_xdk._native import (
    ChatXdkError,
    ConversationArchiveParams,
    ConversationDeleteParams,
    ConversationKeyChangeParams,
    DecryptEventParams,
    DecryptEventsParams,
    DecryptFileParams,
    DecryptFileWithKeyParams,
    EncryptEditParams,
    EncryptFileParams,
    EncryptFileWithKeyParams,
    EncryptForwardParams,
    EncryptMessageParams,
    EncryptReactionParams,
    EncryptReplyParams,
    DecryptionError,
    FileDecryptor,
    FileDecryptorParams,
    FileEncryptor,
    FileEncryptorParams,
    GroupAdminsAddParams,
    GroupAdminsRemoveParams,
    GroupAvatarChangeParams,
    GroupCreateParams,
    GroupDescriptionChangeParams,
    GroupInviteDisableParams,
    GroupInviteEnableParams,
    GroupJoinRejectParams,
    GroupJoinRequestParams,
    GroupLeaveParams,
    GroupMembersChangeParams,
    GroupMembersRemoveParams,
    GroupTitleChangeParams,
    InvalidInputError,
    InvalidPinError,
    InvalidStateError,
    JuiceboxError,
    MarkConversationReadParams,
    MessageTtlChangeParams,
    MessageTtlRemoveParams,
    ScreenCaptureParams,
    ConversationMuteParams,
    SetIdentityParams,
    ImportKeysParams,
    MessageDeleteParams,
    ParseError,
    PublicKeyRegistration,
    PublicKeyRegistrationPayload,
    PublicKeys,
    RecoverSendParams,
    SendPayload,
    SignatureInfo,
    VerificationError,
    base64_to_bytes,
    bytes_to_base64,
    bytes_to_hex,
    code_point_offset_to_utf16,
    detect_image_dimensions,
    detect_mime_type,
    encrypted_file_size,
    extract_entities,
    hex_to_bytes,
    utf8_byte_offset_to_utf16,
)

class ScreenCaptureChange(str, Enum):
    """A screen-capture setting signed by ``prepare_screen_capture``.

    Blocking names are the events X clients sign. Detection names are the
    events this SDK's verifier reconstructs.
    """

    BlockingEnabled = "BlockingEnabled"
    BlockingDisabled = "BlockingDisabled"
    DetectionEnabled = "DetectionEnabled"
    DetectionDisabled = "DetectionDisabled"


# Feature switches (GET /2/chat/features). A chat reads them when it is
# created and when its identity is set, and again while it lives: the native
# core decides what to fetch, when to fetch it again and what an answer
# means, and this module performs each GET on a daemon thread. Nothing here
# is API.


def _start_feature_fetch(fetch_id, url, timeout, max_bytes, delay):
    """Perform a feature GET ``delay`` seconds from now, on a daemon thread
    of its own. The native module calls this with each GET the core wants: a
    chat's first read, and each refresh or retry after a result."""
    global _timer
    fetch = (fetch_id, url, timeout, max_bytes)
    if delay <= 0:
        _threading.Thread(
            target=_perform_feature_fetch, args=fetch, name="chat-xdk-features", daemon=True
        ).start()
        return
    with _waiting_changed:
        if _timer is None:
            timer = _threading.Thread(
                target=_start_waiting_fetches, name="chat-xdk-features-timer", daemon=True
            )
            timer.start()
            _timer = timer
        _heapq.heappush(_waiting, (_time.monotonic() + delay, next(_waiting_order), fetch))
        _waiting_changed.notify()


def _perform_feature_fetch(fetch_id, url, timeout, max_bytes):
    """Perform the GET and report its result to the core, which hands
    ``_start_feature_fetch`` the next one, a refresh or a retry, while a chat
    still waits for one."""
    global _under_way
    with _fork_gate:
        _under_way += 1
    try:
        status, body = _get_features(url, timeout, max_bytes)
    except Exception:
        status, body = 0, b""
    finally:
        with _fork_gate:
            _under_way -= 1
            _fork_gate.notify_all()
    _native._feature_complete(fetch_id, status, body)


# The GETs waiting for their time, soonest first, and the thread that starts
# each one when it is due. One thread waits for them all, so a process whose
# chats read many URLs holds no thread per URL between its GETs.
_waiting = []
_waiting_order = _itertools.count()
_waiting_changed = _threading.Condition()
_timer = None


def _start_waiting_fetches():
    """Start each waiting GET when its time comes, until the process exits."""
    while True:
        with _waiting_changed:
            while not _exit_requested.is_set():
                wait = _waiting[0][0] - _time.monotonic() if _waiting else None
                if wait is not None and wait <= 0:
                    break
                _waiting_changed.wait(wait)
            else:
                return
            fetch = _heapq.heappop(_waiting)[2]
        try:
            _start_feature_fetch(*fetch, 0)
        except RuntimeError:
            # No thread to perform it on: a failed read, which the core retries.
            _native._feature_complete(fetch[0], 0, b"")


# The sockets of the GETs under way, by thread. At exit they are cut short and
# waited for: a daemon thread still inside OpenSSL when the process exits races
# OpenSSL's own cleanup, which can crash the process. The thread waiting for
# the next GET ends instead of starting it.
_requests = {}
_requests_lock = _threading.Lock()
_exiting = False
_exit_requested = _threading.Event()
_tls_context = None


def _proxy_for(scheme, host):
    """The proxy the environment names for a request to ``host``, as its
    ``(address, authorization)``, or None for a direct connection:
    ``HTTPS_PROXY`` or ``HTTP_PROXY`` by ``scheme``, else ``ALL_PROXY``,
    unless ``NO_PROXY`` exempts the host, each in upper or lower case, as
    urllib reads them. ``authorization`` is the ``Proxy-Authorization``
    value for the credentials in the proxy's URL, or None. Only an
    ``http://`` proxy is used; with any other the request connects
    directly."""
    proxies = _urllib_request.getproxies_environment()
    if _urllib_request.proxy_bypass_environment(host, proxies):
        return None
    proxy = proxies.get(scheme) or proxies.get("all")
    if not proxy:
        return None
    parts = _urllib_parse.urlsplit(proxy if "://" in proxy else "http://" + proxy)
    if parts.scheme != "http" or not parts.hostname:
        return None
    authorization = None
    if parts.username is not None:
        credentials = "%s:%s" % (
            _urllib_parse.unquote(parts.username),
            _urllib_parse.unquote(parts.password or ""),
        )
        authorization = "Basic " + _base64.b64encode(credentials.encode()).decode("ascii")
    return (parts.hostname, parts.port or 80), authorization


def _open_tunnel(sock, host, port, authorization):
    """Ask the proxy on ``sock`` for a tunnel to ``host:port``. Raises
    OSError unless the proxy opens one."""
    target = "%s:%d" % ("[%s]" % host if ":" in host else host, port)
    request = "CONNECT %s HTTP/1.1\r\nHost: %s\r\n" % (target, target)
    if authorization:
        request += "Proxy-Authorization: %s\r\n" % authorization
    sock.sendall((request + "\r\n").encode("ascii"))
    response = _http_client.HTTPResponse(sock, method="CONNECT")
    try:
        response.begin()
        if response.status != 200:
            raise OSError("the proxy answered CONNECT with %d" % response.status)
    finally:
        response.close()


def _get_features(url, timeout, max_bytes):
    """GET ``url`` within ``timeout`` seconds, through the proxy the
    environment names for it, if any: the status and the body, read to its
    end or to one byte past ``max_bytes``. Status 0 when no complete
    response arrived in time."""
    global _tls_context
    deadline = _time.monotonic() + timeout
    parts = _urllib_parse.urlsplit(url)
    secure = parts.scheme == "https"
    port = parts.port or (443 if secure else 80)
    proxy = _proxy_for(parts.scheme, parts.hostname)
    address, authorization = proxy or ((parts.hostname, port), None)
    sock = _socket.create_connection(address, timeout=timeout)
    thread = _threading.current_thread()
    with _requests_lock:
        if _exiting:
            sock.close()
            return 0, b""
        _requests[thread] = sock
    try:
        if secure:
            if proxy:
                _open_tunnel(sock, parts.hostname, port, authorization)
            if _tls_context is None:
                import ssl

                _tls_context = ssl.create_default_context()
            with _requests_lock:
                if _exiting:
                    return 0, b""
                sock = _tls_context.wrap_socket(
                    sock, server_hostname=parts.hostname, do_handshake_on_connect=False
                )
                _requests[thread] = sock
            sock.do_handshake()
            connection = _http_client.HTTPSConnection(
                parts.hostname, port, timeout=timeout, context=_tls_context
            )
        else:
            connection = _http_client.HTTPConnection(parts.hostname, port, timeout=timeout)
        connection.sock = sock
        target = (parts.path or "/") + ("?" + parts.query if parts.query else "")
        headers = {"Accept": "application/json"}
        if proxy and not secure:
            # Without a tunnel the proxy needs the whole URL, and its
            # credentials travel with the request.
            target = "http://%s%s" % (parts.netloc, target)
            if authorization:
                headers["Proxy-Authorization"] = authorization
        connection.request("GET", target, headers=headers)
        response = connection.getresponse()
        body = bytearray()
        while len(body) <= max_bytes:
            if _time.monotonic() >= deadline:
                return 0, b""
            chunk = response.read1(max_bytes + 1 - len(body))
            if not chunk:
                break
            body += chunk
        return response.status, bytes(body)
    finally:
        with _requests_lock:
            _requests.pop(thread, None)
        sock.close()


@_atexit.register
def _end_feature_requests():
    """Start no more GETs, cut short the ones under way, and wait for them to
    end, at most 2 seconds."""
    global _exiting
    _exit_requested.set()
    with _waiting_changed:
        _waiting_changed.notify_all()
    with _requests_lock:
        _exiting = True
        for sock in _requests.values():
            try:
                sock.shutdown(_socket.SHUT_RDWR)
            except OSError:
                pass
        threads = list(_requests)
    deadline = _time.monotonic() + 2.0
    for thread in threads:
        thread.join(max(0.0, deadline - _time.monotonic()))


# A fork copies the process as it is, with only the forking thread in the
# copy. A GET under way on another thread at that moment may hold a lock of
# the resolver's or of OpenSSL's, which nothing in the child ever releases:
# the child then hangs the next time it resolves a name or opens a TLS
# connection, its own included. So a fork holds new GETs back at this gate
# and waits for the ones under way, at most _FORK_WAIT seconds.
_fork_gate = _threading.Condition()
_under_way = 0
_FORK_WAIT = 2.0


def _wait_for_feature_fetches_before_fork():
    """Before a fork: hold new GETs back until it is over, and wait for the
    ones under way."""
    _fork_gate.acquire()
    deadline = _time.monotonic() + _FORK_WAIT
    while _under_way and (remaining := deadline - _time.monotonic()) > 0:
        _fork_gate.wait(remaining)


def _resume_feature_fetches_after_fork():
    """After a fork, in the parent: let the GETs held back go on."""
    _fork_gate.release()


def _restart_feature_fetches_after_fork():
    """In a forked child: the threads that perform and wait for GETs stayed
    in the parent, so let go of its GETs and start again every read a chat of
    this process still waits for."""
    global _fork_gate, _under_way, _requests_lock, _waiting_changed, _timer
    global _exiting, _exit_requested, _tls_context
    _fork_gate = _threading.Condition()
    _under_way = 0
    _requests_lock = _threading.Lock()
    _waiting_changed = _threading.Condition()
    _exit_requested = _threading.Event()
    _exiting = False
    _timer = None
    _tls_context = None
    _waiting.clear()
    for sock in _requests.values():
        # This closes the child's handle only: the parent's request goes on.
        sock.close()
    _requests.clear()
    _native._feature_restart()


if hasattr(_os, "register_at_fork"):
    _os.register_at_fork(
        before=_wait_for_feature_fetches_before_fork,
        after_in_parent=_resume_feature_fetches_after_fork,
        after_in_child=_restart_feature_fetches_after_fork,
    )

_native._feature_set_starter(_start_feature_fetch)


class QuickReplyOption(TypedDict, total=False):
    """A single selectable quick-reply option."""

    id: Optional[str]
    label: Optional[str]
    metadata: Optional[str]
    description: Optional[str]


class QuickReplyOptionsRequest(TypedDict, total=False):
    """The options offered by a quick-reply request."""

    id: Optional[str]
    options: Optional[list[QuickReplyOption]]


class QuickReplyOptionsResponse(TypedDict, total=False):
    """The option selected in a quick-reply response."""

    request_id: Optional[str]
    metadata: Optional[str]
    selected_option_id: Optional[str]


class QuickReplyRequest(TypedDict):
    """A quick-reply request offering a set of selectable options."""

    options: QuickReplyOptionsRequest


class QuickReplyResponse(TypedDict):
    """A quick-reply response selecting a previously offered option."""

    options: QuickReplyOptionsResponse


class QuickReply(TypedDict, total=False):
    """A quick reply carried by a text message.

    Set exactly one of ``request`` (offering selectable options) or
    ``response`` (selecting one). The ``quick_reply`` of decrypted text
    content has this shape, so a received value can be sent back unchanged.
    """

    request: QuickReplyRequest
    response: QuickReplyResponse

class CallToAction(TypedDict):
    """A call-to-action button (label plus URL) attached to a text message.

    The ``ctas`` list of decrypted text content has this shape, so received
    values can be sent back unchanged.
    """

    label: str
    url: str


class GroupText(TypedDict, total=False):
    """A group title or description as a received event carries it.

    The ``title`` of a ``Created`` group change, the ``new_title`` of a
    ``TitleChanged`` one and the ``new_description`` of a
    ``DescriptionChanged`` one have this shape. ``kind`` ``"Text"`` carries
    ``text``: the value decrypted, or the plaintext an event that names no
    key version carries. ``kind`` ``"Unavailable"`` carries ``raw``: a value
    the SDK could not decrypt, as the event carries it. 0.5.x apps sent
    titles as plaintext while naming a key version, so show ``raw`` when a
    title isn't decryptable. A member removal re-encrypts the title and
    description under the new key; those re-encryptions aren't changes, and
    decrypt drops them.
    """

    kind: Literal["Text", "Unavailable"]
    text: str
    raw: str


class ConnectedApp(TypedDict, total=False):
    """One connected-app entry from ``GET /2/users/:id/public_keys``
    (``connected_apps``)."""

    client_app_id: Union[str, int]
    owner_id: Union[str, int]
    public_key: str
    public_key_version: Union[str, int]
    signing_public_key: str
    identity_public_key_signature: str


class SkippedConnectedApp(TypedDict):
    """A connected-app entry skipped when preparing conversation keys."""

    client_app_id: str
    reason: str


class ThirdPartyAppSignature(TypedDict, total=False):
    """Connected-app signature included on a signed action in connected-app mode."""

    signature: str
    public_key_version: str
    signature_version: str
    client_application_id: str
    owner_user_id: str


class SigningKeyEntry(TypedDict, total=False):
    """A participant's signing key, as ``GET /2/users/:id/public_keys``
    returns it, for verifying the events they sign."""

    user_id: str
    public_key_version: str
    public_key: str
    identity_public_key: str
    identity_public_key_signature: str
    connected_apps: list[ConnectedApp]
    connected_apps_version: str
    connected_apps_binding_signature: str


class PublicKeyInput(TypedDict, total=False):
    """A participant's identity key, to encrypt a new conversation key to."""

    user_id: str
    identity_public_key: str
    public_key_version: str
    connected_apps: list[ConnectedApp]


class PublicKeyRecord(TypedDict, total=False):
    """One of a user's public keys, as ``GET /2/users/:id/public_keys``
    returns it in ``data``: what ``add_public_keys`` takes and the hook of
    ``set_resolve_public_keys`` returns, by user id.

    ``public_key`` is the identity key and ``signing_public_key`` the signing
    key at ``public_key_version``. ``connected_apps`` metadata is preserved;
    any other keys, such as ``juicebox_config``, are ignored. A record without
    a key version, an identity key or a signing key is left out."""

    public_key_version: Union[str, int]
    public_key: str
    signing_public_key: str
    identity_public_key_signature: str
    connected_apps: list[ConnectedApp]
    connected_apps_version: Union[str, int]
    connected_apps_binding_signature: str


# The hook ``Chat.set_resolve_public_keys`` takes: called with user ids, it
# returns each user's public-key records by user id, leaving out a user it has
# nothing for; ``None`` is no records at all. A record is typed as any mapping
# as well, so that a response's parsed JSON passes a type checker as it is.
ResolvePublicKeys = Callable[
    [list[str]],
    Optional[Mapping[str, Sequence[Union[PublicKeyRecord, Mapping[str, Any]]]]],
]


class ConversationKeyResult(TypedDict):
    """The conversation keys a batch's key changes carry, and the key version
    to encrypt with.

    ``keys_by_conversation`` and ``latest_versions`` are keyed by
    conversation id, in the form events carry: a group's ``g…`` id, and a
    one-to-one's two user ids ordered numerically and colon-separated.
    ``keys`` and ``latest_version`` hold the same without the conversation
    id, for a batch whose events all belong to one conversation.

    ``keys`` maps key version to key over every conversation of the batch; a
    version that key changes of more than one conversation carry is left out
    of it, because a lookup by version alone cannot say which conversation's
    key it wants. ``keys_by_conversation`` holds each key under the
    conversation of the key change that carries it.

    ``latest_versions`` maps each conversation to the version to encrypt
    with there: from ``decrypt_events``, the newest version whose key change
    verified, with no entry for a conversation without one; from
    ``extract_conversation_keys``, which checks no signature, the
    conversation's highest version in the batch. ``latest_version`` is that
    version when every event of the batch belongs to one conversation,
    ``None`` when that conversation has none, and ``None`` for a batch whose
    events belong to more than one conversation."""

    keys: dict[str, bytes]
    keys_by_conversation: dict[str, dict[str, bytes]]
    latest_version: Optional[str]
    latest_versions: dict[str, str]


class DecryptedEvent(TypedDict, total=False):
    """One event of a ``decrypt_events`` batch: the decrypted ``event`` and,
    for a message, ``original_b64``, its raw event."""

    event: dict[str, Any]
    original_b64: str


class UnverifiedKeyChange(TypedDict):
    """A key change in a ``decrypt_events`` batch whose key this identity
    decrypted but whose signature did not verify.

    ``reason`` is ``"MissingSigningKey"`` when none of the signing keys the
    call verified with is the sender's at the key version the signature names
    (pass the public keys of ``sender_id`` as signing keys and decrypt
    again), ``"RejectedSigningKey"`` when that key was among the signing
    keys but its identity binding does not verify (it is in
    ``rejected_signing_keys``, and fetching the same entry again changes
    nothing), ``"InvalidSignature"`` when the signature does not verify
    against the sender's signing key, and ``"Unverifiable"`` when the key
    change carries no signature or one this SDK cannot check.
    ``key_dropped`` says whether its key was left out of
    ``conversation_keys``, so the messages of its conversation under that
    key version did not decrypt; a key that was kept decrypts messages but
    never becomes the version to encrypt with.
    """

    reason: Literal[
        "MissingSigningKey", "RejectedSigningKey", "InvalidSignature", "Unverifiable"
    ]
    key_dropped: bool
    conversation_id: Optional[str]
    conversation_key_version: str
    sender_id: Optional[str]
    public_key_version: Optional[str]


class UndecryptableKeyChange(TypedDict):
    """A key change in a ``decrypt_events`` batch whose conversation key this
    identity could not decrypt.

    ``reason`` is ``"Locked"`` when no identity key is loaded,
    ``"NotARecipient"`` when the key change holds no key for this chat's
    user (the user ``set_identity`` names; without a session identity, it
    holds no key at all), ``"OtherKeyVersion"`` when it holds keys for that
    user but none at this chat's key version (check the key version given to
    ``set_identity`` or ``import_keys``), and ``"DecryptionFailed"`` when a
    key it holds for this chat's key version does not decrypt under the
    loaded identity key.
    """

    reason: Literal["Locked", "NotARecipient", "OtherKeyVersion", "DecryptionFailed"]
    conversation_id: Optional[str]
    conversation_key_version: str
    sender_id: Optional[str]


class RejectedSigningKey(TypedDict):
    """A signing key a ``decrypt_events`` call left out of verification
    because its identity binding does not verify:
    ``identity_public_key_signature`` is not the signing key's signature
    over ``identity_public_key``."""

    user_id: str
    public_key_version: str


class MissingSigningKey(TypedDict):
    """A signing key a ``decrypt_events`` call did not have: an event's
    signature names it, and it was not among the signing keys the call
    verified with. ``user_id`` is the event's sender and
    ``public_key_version`` the key version its signature names. Fetch the
    user's public keys (``GET /2/users/:id/public_keys``), add them with
    ``add_public_keys``, and decrypt again."""

    user_id: str
    public_key_version: str


class DecryptEventsResult(TypedDict):
    """What ``decrypt_events`` returns.

    ``errors``, ``unverified_key_changes``, ``undecryptable_key_changes``
    and ``missing_signing_keys`` are keyed by an event's index in the batch,
    as a string, and ``rejected_signing_keys`` by a signing key's index, as
    a string. Each is empty when it has nothing to report.

    ``errors`` holds the error of each event left out of ``events``: one
    that failed, or one decrypt drops, such as a member removal's title or
    description re-encrypted under the new key. ``unverified_key_changes``
    holds each key change whose signature did not verify,
    ``undecryptable_key_changes`` each key change whose conversation key
    this identity could not decrypt, and ``rejected_signing_keys`` each of
    the signing keys the call verified with that it left out because its
    identity binding does not verify. ``missing_signing_keys`` holds, for
    each signed event whose sender's signing key was not among the keys the
    call verified with, that sender and the key version the event's
    signature names; ``Chat.missing_public_keys`` lists the users to fetch
    keys for from it."""

    events: list[DecryptedEvent]
    conversation_keys: ConversationKeyResult
    errors: dict[str, str]
    unverified_key_changes: dict[str, UnverifiedKeyChange]
    undecryptable_key_changes: dict[str, UndecryptableKeyChange]
    rejected_signing_keys: dict[str, RejectedSigningKey]
    missing_signing_keys: dict[str, MissingSigningKey]


class SendProblem(str, Enum):
    """Send problem kind passed to ``Chat.recover_send``."""

    CONVERSATION_KEY_OUT_OF_DATE = "conversation_key_out_of_date"
    RECIPIENT_KEY_CHANGED = "recipient_key_changed"


class SendRecoveryAction(str, Enum):
    """Next step after ``Chat.recover_send`` succeeds."""

    REENCRYPT = "reencrypt"
    ROTATE_KEY = "rotate_key"


class ConversationKeyRecord(TypedDict, total=False):
    """One conversation key record for a conversation."""

    key_version: Union[str, int, None]
    conversation_id: Optional[str]
    encoded_event: Optional[str]


ResolveConversationKeys = Callable[
    [str, list[str]],
    Optional[Sequence[ConversationKeyRecord]],
]


class MessageEventSignature(TypedDict, total=False):
    """The signature of an action, as requests carry it."""

    signature: str
    signature_version: str
    public_key_version: str
    signing_public_key: str
    third_party_app_signature: ThirdPartyAppSignature


class ActionSignature(TypedDict):
    """A signed action, ready to send in a request's ``action_signatures``."""

    message_id: str
    encoded_message_event_detail: str
    message_event_signature: MessageEventSignature


class PreparedAction(TypedDict):
    """The signed actions of a ``prepare_*`` call that changes no key."""

    action_signatures: list[ActionSignature]
    rest_conversation_id: str
    request_body: dict[str, Any]


class PreparedGroupMetadataChange(TypedDict):
    """A group title or description encrypted under the conversation key,
    with its signed action."""

    encrypted_value: str
    conversation_key_version: str
    action_signatures: list[ActionSignature]
    rest_conversation_id: str
    request_body: dict[str, Any]


class ConversationParticipantKey(TypedDict):
    """A new conversation key encrypted to one participant's identity key."""

    user_id: str
    encrypted_conversation_key: str
    public_key_version: str


class PreparedConversationChange(TypedDict, total=False):
    """A new conversation key, encrypted to every participant, with the
    signed actions that carry it. Prefer forwarding ``request_body`` directly
    to the endpoint using ``rest_conversation_id`` in the URL path."""

    conversation_id: str
    conversation_key: bytes
    conversation_key_version: str
    conversation_participant_keys: list[ConversationParticipantKey]
    connected_app_conversation_keys: list[ConversationParticipantKey]
    action_signatures: list[ActionSignature]
    encrypted_title: str
    encrypted_description: str
    rest_conversation_id: str
    request_body: dict[str, Any]
    skipped_connected_apps: list[SkippedConnectedApp]


class SendRecovery(TypedDict, total=False):
    """Result from ``Chat.recover_send``."""

    action: SendRecoveryAction
    conversation_key_version: str
    key_change: PreparedConversationChange


def _documented_natively(method):
    """Give ``method``, which runs the native method of its name, that
    method's docstring."""
    method.__doc__ = getattr(_native.Chat, method.__name__).__doc__
    return method


class Chat(_native.Chat):
    """The X Chat encryption SDK.

    ``Chat(config_json)`` keeps the keys in Juicebox with the Juicebox
    configuration the X API returns; ``Chat()`` manages them with
    ``import_keys`` and ``generate_keypairs`` alone, or takes the config
    later from ``update_config``. Until a chat has one, ``setup``,
    ``unlock``, ``change_pin`` and ``delete`` raise ``InvalidStateError``.
    The ``_async`` methods run the Juicebox round trips on a worker thread,
    for an ``asyncio`` loop.
    """

    # The hooks set_resolve_public_keys and set_resolve_conversation_keys set.
    _resolve_public_keys = None
    _resolve_conversation_keys = None

    def set_resolve_public_keys(self, hook):
        """Set the hook that fetches users' public keys, or remove it with
        ``None``.

        The hook is called with a list of user ids and returns a dict from
        user id to the list of records ``GET /2/users/{id}/public_keys``
        returns in ``data`` for that user, as ``add_public_keys`` takes
        them. It leaves out a user it has nothing for, and may return
        ``None`` for no records at all. With a hook set:

        - ``decrypt_events``, when its ``signing_keys`` is ``None`` or
          empty, calls the hook for ``missing_public_keys`` of its result,
          adds the records it returns, and returns the result of decrypting
          the batch once more.
        - ``prepare_conversation_key_change``, ``prepare_group_create``,
          ``prepare_group_members_change`` and
          ``prepare_group_members_remove``, when their ``public_keys`` is
          ``None`` or empty, call the hook for the members who have no
          stored public key and add the records it returns, then encrypt
          the new key to the stored keys.

        The hook runs on the calling thread, and an exception it raises
        reaches the caller of the method that called it. A user whose lookup
        brought no key is not asked for again for a minute.

        Setting a hook turns the key cache on (``set_cache_keys``); removing
        it leaves the cache as it is.

        Args:
            hook: A callable, or ``None`` to remove the hook.

        Raises:
            TypeError: ``hook`` is neither callable nor ``None``.
        """
        if hook is not None and not callable(hook):
            raise TypeError("hook must be callable or None")
        self._resolve_public_keys = hook
        if hook is not None:
            self.set_cache_keys(True)

    def set_resolve_conversation_keys(self, hook):
        """Set the hook that fetches conversation keys from
        ``GET /2/chat/conversations/:id/keys``, or remove it with ``None``.

        The hook is called with ``(conversation_id, key_versions)``, where
        ``conversation_id`` is in REST form (``A-B`` for 1:1, ``g…`` for
        groups) and ``key_versions`` is ``[]`` for the latest key or a list of
        needed key version strings. It returns a list of conversation key
        records (the ``data`` array from the API). Signing and the key cache
        stay on canonical ``A:B``. Setting a hook turns the key cache on
        (``set_cache_keys``).
        """
        if hook is not None and not callable(hook):
            raise TypeError("hook must be callable or None")
        self._resolve_conversation_keys = hook
        if hook is not None:
            self.set_cache_keys(True)

    @staticmethod
    def _collect_conversation_key_records(response):
        if response is None:
            return []
        if isinstance(response, list):
            return list(response)
        if isinstance(response, Mapping):
            if "data" in response:
                data = response.get("data")
                return list(data) if isinstance(data, list) else []
            if "encoded_event" in response or "encodedEvent" in response:
                return [response]
            return []
        return list(response)

    def _resolve_signer_public_keys_for_records(self, records):
        hook = self._resolve_public_keys
        if hook is None or records is None:
            return
        missing = self._missing_public_keys_for_conversation_key_records(records)
        if missing:
            self.add_public_keys(hook(missing) or {})

    @_documented_natively
    def add_conversation_keys(self, records):
        self._resolve_signer_public_keys_for_records(records)
        return super().add_conversation_keys(records)

    @_documented_natively
    def recover_send(self, params):
        if not isinstance(params, RecoverSendParams):
            return super().recover_send(params)
        plan = self._send_recovery_fetch_plan(params)
        conversation_keys = params.conversation_keys
        public_keys = params.public_keys
        if plan["fetch_conversation_keys"]:
            hook = self._resolve_conversation_keys
            if hook is None:
                raise InvalidStateError(
                    "no conversation_keys provided and no resolve_conversation_keys hook is set"
                )
            conversation_keys = hook(plan["conversation_id"], [])
        if plan["problem"] == SendProblem.CONVERSATION_KEY_OUT_OF_DATE.value and conversation_keys is not None:
            self._resolve_signer_public_keys_for_records(conversation_keys)
        if plan["fetch_public_keys"]:
            hook = self._resolve_public_keys
            if hook is None:
                if public_keys is None:
                    raise InvalidStateError(
                        "no public_keys provided and no resolve_public_keys hook is set"
                    )
            else:
                fetched = hook(plan["fetch_public_keys"]) or {}
                if public_keys is not None:
                    merged = dict(fetched)
                    merged.update(public_keys)
                    public_keys = merged
                else:
                    public_keys = fetched
        next_params = RecoverSendParams(
            params.conversation_id,
            params.problem,
            member_ids=params.member_ids,
            conversation_keys=conversation_keys,
            public_keys=public_keys,
            sender_id=params.sender_id,
            signing_key_version=params.signing_key_version,
        )
        return super().recover_send(next_params)

    def _ensure_conversation_key(self, conversation_id, sender_id=None):
        hook = self._resolve_conversation_keys
        if hook is None:
            return
        rest_id = self._needs_conversation_key(conversation_id, sender_id)
        if rest_id is not None:
            self.add_conversation_keys(hook(rest_id, []))

    def _ensure_conversation_key_for_event(self, event_b64):
        hook = self._resolve_conversation_keys
        if hook is None or not event_b64:
            return
        rest_id = self._needs_conversation_key_for_event(event_b64)
        if rest_id is not None:
            self.add_conversation_keys(hook(rest_id, []))

    def _resolve_public_keys_for_send(self, conversation_id=None, target_event=None, sender_id=None):
        hook = self._resolve_public_keys
        if hook is None:
            return
        missing = self._missing_public_keys_for_send(conversation_id, target_event, sender_id)
        if missing:
            self.add_public_keys(hook(missing))

    @_documented_natively
    def encrypt_message(self, params):
        if isinstance(params, EncryptMessageParams):
            self._resolve_public_keys_for_send(
                conversation_id=params.conversation_id, sender_id=params.sender_id
            )
            if not params.conversation_key and not params.conversation_key_version:
                self._ensure_conversation_key(params.conversation_id, params.sender_id)
        return super().encrypt_message(params)

    @_documented_natively
    def encrypt_forward(self, params):
        if isinstance(params, EncryptForwardParams):
            self._resolve_public_keys_for_send(
                conversation_id=params.conversation_id, sender_id=params.sender_id
            )
            if not params.conversation_key and not params.conversation_key_version:
                self._ensure_conversation_key(params.conversation_id, params.sender_id)
        return super().encrypt_forward(params)

    @_documented_natively
    def encrypt_reply(self, params):
        if isinstance(params, EncryptReplyParams):
            self._resolve_public_keys_for_send(
                conversation_id=params.conversation_id, sender_id=params.sender_id
            )
            if not params.conversation_key and not params.conversation_key_version:
                self._ensure_conversation_key(params.conversation_id, params.sender_id)
        return super().encrypt_reply(params)

    @_documented_natively
    def encrypt_add_reaction(self, params):
        if isinstance(params, EncryptReactionParams):
            self._resolve_public_keys_for_send(
                conversation_id=params.conversation_id,
                target_event=params.target_event,
                sender_id=params.sender_id,
            )
            if not params.conversation_key and not params.conversation_key_version:
                if params.conversation_id:
                    self._ensure_conversation_key(params.conversation_id, params.sender_id)
                elif params.target_event:
                    self._ensure_conversation_key_for_event(params.target_event)
        return super().encrypt_add_reaction(params)

    @_documented_natively
    def encrypt_remove_reaction(self, params):
        if isinstance(params, EncryptReactionParams):
            self._resolve_public_keys_for_send(
                conversation_id=params.conversation_id,
                target_event=params.target_event,
                sender_id=params.sender_id,
            )
            if not params.conversation_key and not params.conversation_key_version:
                if params.conversation_id:
                    self._ensure_conversation_key(params.conversation_id, params.sender_id)
                elif params.target_event:
                    self._ensure_conversation_key_for_event(params.target_event)
        return super().encrypt_remove_reaction(params)

    @_documented_natively
    def encrypt_edit(self, params):
        if isinstance(params, EncryptEditParams):
            self._resolve_public_keys_for_send(
                conversation_id=params.conversation_id,
                target_event=params.target_event,
                sender_id=params.sender_id,
            )
            if not params.conversation_key and not params.conversation_key_version:
                if params.conversation_id:
                    self._ensure_conversation_key(params.conversation_id, params.sender_id)
                elif params.target_event:
                    self._ensure_conversation_key_for_event(params.target_event)
        return super().encrypt_edit(params)

    @_documented_natively
    def prepare_message_delete(self, params):
        if isinstance(params, MessageDeleteParams):
            self._resolve_public_keys_for_send(
                conversation_id=params.conversation_id, sender_id=params.sender_id
            )
        return super().prepare_message_delete(params)

    @_documented_natively
    def prepare_mark_conversation_read(self, params):
        if isinstance(params, MarkConversationReadParams):
            self._resolve_public_keys_for_send(
                conversation_id=params.conversation_id, sender_id=params.sender_id
            )
        return super().prepare_mark_conversation_read(params)

    @_documented_natively
    def prepare_message_ttl_change(self, params):
        if isinstance(params, MessageTtlChangeParams):
            self._resolve_public_keys_for_send(
                conversation_id=params.conversation_id, sender_id=params.sender_id
            )
        return super().prepare_message_ttl_change(params)

    @_documented_natively
    def prepare_message_ttl_remove(self, params):
        if isinstance(params, MessageTtlRemoveParams):
            self._resolve_public_keys_for_send(
                conversation_id=params.conversation_id, sender_id=params.sender_id
            )
        return super().prepare_message_ttl_remove(params)

    @_documented_natively
    def prepare_conversation_mute(self, params):
        if isinstance(params, ConversationMuteParams):
            self._resolve_public_keys_for_send(
                conversation_id=params.conversation_id, sender_id=params.sender_id
            )
        return super().prepare_conversation_mute(params)

    @_documented_natively
    def prepare_screen_capture(self, params):
        if isinstance(params, ScreenCaptureParams):
            self._resolve_public_keys_for_send(
                conversation_id=params.conversation_id, sender_id=params.sender_id
            )
        return super().prepare_screen_capture(params)

    @_documented_natively
    def prepare_conversation_archive(self, params):
        if isinstance(params, ConversationArchiveParams):
            self._resolve_public_keys_for_send(
                conversation_id=params.conversation_id, sender_id=params.sender_id
            )
        return super().prepare_conversation_archive(params)

    @_documented_natively
    def prepare_conversation_delete(self, params):
        if isinstance(params, ConversationDeleteParams):
            self._resolve_public_keys_for_send(
                conversation_id=params.conversation_id, sender_id=params.sender_id
            )
        return super().prepare_conversation_delete(params)

    @_documented_natively
    def encrypt_file(self, params):
        if (
            isinstance(params, EncryptFileParams)
            and not params.conversation_key
            and not params.conversation_key_version
            and params.event_b64
        ):
            self._ensure_conversation_key_for_event(params.event_b64)
        return super().encrypt_file(params)

    @_documented_natively
    def file_encryptor(self, params):
        if (
            isinstance(params, FileEncryptorParams)
            and not params.conversation_key
            and not params.conversation_key_version
            and params.event_b64
        ):
            self._ensure_conversation_key_for_event(params.event_b64)
        return super().file_encryptor(params)

    @_documented_natively
    def prepare_group_leave(self, params):
        if isinstance(params, GroupLeaveParams):
            self._resolve_public_keys_for_send(
                conversation_id=params.conversation_id, sender_id=params.sender_id
            )
        return super().prepare_group_leave(params)

    @_documented_natively
    def prepare_group_title_change(self, params):
        if isinstance(params, GroupTitleChangeParams):
            self._resolve_public_keys_for_send(
                conversation_id=params.conversation_id, sender_id=params.sender_id
            )
            if not params.conversation_key and not params.conversation_key_version:
                self._ensure_conversation_key(params.conversation_id, params.sender_id)
        return super().prepare_group_title_change(params)

    @_documented_natively
    def prepare_group_description_change(self, params):
        if isinstance(params, GroupDescriptionChangeParams):
            self._resolve_public_keys_for_send(
                conversation_id=params.conversation_id, sender_id=params.sender_id
            )
            if not params.conversation_key and not params.conversation_key_version:
                self._ensure_conversation_key(params.conversation_id, params.sender_id)
        return super().prepare_group_description_change(params)

    @_documented_natively
    def prepare_group_avatar_change(self, params):
        if isinstance(params, GroupAvatarChangeParams):
            self._resolve_public_keys_for_send(
                conversation_id=params.conversation_id, sender_id=params.sender_id
            )
            if not params.conversation_key_version:
                self._ensure_conversation_key(params.conversation_id, params.sender_id)
        return super().prepare_group_avatar_change(params)

    @_documented_natively
    def prepare_group_admins_add(self, params):
        if isinstance(params, GroupAdminsAddParams):
            self._resolve_public_keys_for_send(
                conversation_id=params.conversation_id, sender_id=params.sender_id
            )
        return super().prepare_group_admins_add(params)

    @_documented_natively
    def prepare_group_admins_remove(self, params):
        if isinstance(params, GroupAdminsRemoveParams):
            self._resolve_public_keys_for_send(
                conversation_id=params.conversation_id, sender_id=params.sender_id
            )
        return super().prepare_group_admins_remove(params)

    @_documented_natively
    def prepare_group_invite_enable(self, params):
        if isinstance(params, GroupInviteEnableParams):
            self._resolve_public_keys_for_send(
                conversation_id=params.conversation_id, sender_id=params.sender_id
            )
        return super().prepare_group_invite_enable(params)

    @_documented_natively
    def prepare_group_invite_disable(self, params):
        if isinstance(params, GroupInviteDisableParams):
            self._resolve_public_keys_for_send(
                conversation_id=params.conversation_id, sender_id=params.sender_id
            )
        return super().prepare_group_invite_disable(params)

    @_documented_natively
    def prepare_group_join_request(self, params):
        if isinstance(params, GroupJoinRequestParams):
            self._resolve_public_keys_for_send(
                conversation_id=params.conversation_id, sender_id=params.sender_id
            )
        return super().prepare_group_join_request(params)

    @_documented_natively
    def prepare_group_join_reject(self, params):
        if isinstance(params, GroupJoinRejectParams):
            self._resolve_public_keys_for_send(
                conversation_id=params.conversation_id, sender_id=params.sender_id
            )
        return super().prepare_group_join_reject(params)

    @_documented_natively
    def decrypt_events(self, params):
        result = super().decrypt_events(params)
        hook = self._resolve_public_keys
        ckey_hook = self._resolve_conversation_keys

        for _pass in range(2):
            fetched_any = False

            if hook is not None and not params.signing_keys:
                missing = self.missing_public_keys(result)
                if missing:
                    self.add_public_keys(hook(missing) or {})
                    fetched_any = True

            if ckey_hook is not None and params.events:
                missing_ckeys = self._missing_conversation_keys_in_events(list(params.events))
                for conv_id, versions in missing_ckeys.items():
                    records = self._collect_conversation_key_records(ckey_hook(conv_id, versions))
                    if records:
                        try:
                            self.add_conversation_keys(records)
                            fetched_any = True
                        except ChatXdkError:
                            # Invalid fetched records for one conversation stay
                            # uncached without affecting other conversations.
                            pass

            if not fetched_any:
                break
            result = super().decrypt_events(params)

        return result

    def _fetch_public_keys_for(self, call, params):
        """With a hook set, fetch through the hook any public keys the prepare
        call ``call`` is missing and store them."""
        hook = self._resolve_public_keys
        if hook is None:
            return
        missing = self._missing_public_keys_for(call, params)
        if missing:
            self.add_public_keys(hook(missing) or {})

    @_documented_natively
    def prepare_conversation_key_change(self, params):
        self._fetch_public_keys_for("conversation_key_change", params)
        return super().prepare_conversation_key_change(params)

    @_documented_natively
    def prepare_group_create(self, params):
        self._fetch_public_keys_for("group_create", params)
        return super().prepare_group_create(params)

    @_documented_natively
    def prepare_group_members_change(self, params):
        self._fetch_public_keys_for("group_members_change", params)
        return super().prepare_group_members_change(params)

    @_documented_natively
    def prepare_group_members_remove(self, params):
        self._fetch_public_keys_for("group_members_remove", params)
        return super().prepare_group_members_remove(params)

    async def setup_async(self, pin):
        """``setup`` on a worker thread."""
        return await _asyncio.to_thread(self.setup, pin)

    async def unlock_async(self, pin):
        """``unlock`` on a worker thread."""
        return await _asyncio.to_thread(self.unlock, pin)

    async def change_pin_async(self, old_pin, new_pin):
        """``change_pin`` on a worker thread."""
        return await _asyncio.to_thread(self.change_pin, old_pin, new_pin)

    async def delete_async(self):
        """``delete`` on a worker thread."""
        return await _asyncio.to_thread(self.delete)


__all__ = [
    "ActionSignature",
    "Chat",
    "ChatXdkError",
    "ConversationArchiveParams",
    "ConversationDeleteParams",
    "ConversationKeyChangeParams",
    "ConversationKeyResult",
    "ConversationParticipantKey",
    "DecryptEventParams",
    "DecryptEventsParams",
    "DecryptEventsResult",
    "DecryptFileParams",
    "DecryptFileWithKeyParams",
    "DecryptedEvent",
    "DecryptionError",
    "EncryptEditParams",
    "EncryptFileParams",
    "EncryptFileWithKeyParams",
    "EncryptForwardParams",
    "EncryptMessageParams",
    "EncryptReactionParams",
    "EncryptReplyParams",
    "FileDecryptor",
    "FileDecryptorParams",
    "FileEncryptor",
    "FileEncryptorParams",
    "GroupAdminsAddParams",
    "GroupAdminsRemoveParams",
    "GroupAvatarChangeParams",
    "GroupCreateParams",
    "GroupDescriptionChangeParams",
    "GroupInviteDisableParams",
    "GroupInviteEnableParams",
    "GroupJoinRejectParams",
    "GroupJoinRequestParams",
    "GroupLeaveParams",
    "GroupMembersChangeParams",
    "GroupMembersRemoveParams",
    "GroupText",
    "GroupTitleChangeParams",
    "ImportKeysParams",
    "InvalidInputError",
    "InvalidPinError",
    "InvalidStateError",
    "JuiceboxError",
    "MarkConversationReadParams",
    "MessageDeleteParams",
    "MessageEventSignature",
    "MissingSigningKey",
    "MessageTtlChangeParams",
    "MessageTtlRemoveParams",
    "ConversationMuteParams",
    "ParseError",
    "PreparedAction",
    "PreparedConversationChange",
    "PreparedGroupMetadataChange",
    "PublicKeyInput",
    "PublicKeyRecord",
    "PublicKeyRegistration",
    "PublicKeyRegistrationPayload",
    "PublicKeys",
    "CallToAction",
    "ConnectedApp",
    "ThirdPartyAppSignature",
    "SkippedConnectedApp",
    "QuickReply",
    "QuickReplyOption",
    "QuickReplyOptionsRequest",
    "QuickReplyOptionsResponse",
    "QuickReplyRequest",
    "QuickReplyResponse",
    "ConversationKeyRecord",
    "RecoverSendParams",
    "RejectedSigningKey",
    "ResolveConversationKeys",
    "ResolvePublicKeys",
    "ScreenCaptureChange",
    "ScreenCaptureParams",
    "SendPayload",
    "SendProblem",
    "SendRecovery",
    "SendRecoveryAction",
    "SetIdentityParams",
    "SignatureInfo",
    "SigningKeyEntry",
    "UndecryptableKeyChange",
    "UnverifiedKeyChange",
    "VerificationError",
    "base64_to_bytes",
    "bytes_to_base64",
    "bytes_to_hex",
    "code_point_offset_to_utf16",
    "detect_image_dimensions",
    "detect_mime_type",
    "encrypted_file_size",
    "extract_entities",
    "hex_to_bytes",
    "utf8_byte_offset_to_utf16",
]
