"""Test doubles for the two things the tool reaches over the network.

- ``FakeXApi``: a local HTTP server for the two public-key routes. It checks
  each request's authorization, checks a registration's key binding with the
  real SDK, and can be told to fail a call.
- ``FakeRealm``: an in-memory stand-in for the Juicebox realms. Its ``Chat``
  subclass replaces only ``setup`` and ``unlock``, the two calls that need a
  realm; key generation, export, import and matching are the real SDK.
"""

from __future__ import annotations

import collections
import json
import re
import threading
import urllib.parse
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Optional

from chat_xdk import Chat, ImportKeysParams, InvalidPinError, JuiceboxError

from xchat_key_setup.oauth1 import authorization_header
from xchat_key_setup.x_api import UserCredential

CONSUMER_KEY = "test-consumer-key"
CONSUMER_SECRET = "test-consumer-secret-0123456789"

_REGISTRATION_FIELDS = {
    "public_key",
    "signing_public_key",
    "identity_public_key_signature",
    "signing_public_key_signature",
    "public_key_fingerprint",
    "registration_method",
}


def _realm_token(user_id: str) -> str:
    return f"realm-token-{user_id}"


def _juicebox_config(user_id: str) -> dict[str, Any]:
    """A config in the shape the X API returns, with one token per user so
    the fake realm can tell the users apart."""
    address = "https://realm.example/"
    key_store = {
        "realms": [{"id": "aa11", "address": address}],
        "register_threshold": 1,
        "recover_threshold": 1,
        "pin_hashing_mode": "Standard2019",
    }
    return {
        "key_store_token_map_json": json.dumps(key_store),
        "max_guess_count": 20,
        "token_map": [
            {"key": "aa11", "value": {"address": address, "token": _realm_token(user_id)}}
        ],
    }


@dataclass
class _Fault:
    status: int
    headers: dict[str, str] = field(default_factory=dict)
    body: Optional[dict[str, Any]] = None
    #: Apply the registration, then answer with ``status``: a lost response.
    apply: bool = False


class FakeXApi:
    def __init__(self) -> None:
        self.records: dict[str, list[dict[str, Any]]] = {}
        self.calls: list[tuple[str, str]] = []
        self.registrations: list[tuple[str, dict[str, Any]]] = []
        self.connected_app_id: Optional[str] = None
        self._bearer: dict[str, str] = {}
        self._oauth1: dict[str, tuple[str, str]] = {}
        self._faults: dict[tuple[str, str], collections.deque[_Fault]] = {}
        self._lock = threading.Lock()
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self._thread = threading.Thread(
            target=self._server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        self._thread.start()

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self._server.server_address[1]}"

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join()

    def add_user(
        self, user_id: str, *, with_keys: bool = False, oauth1: bool = False
    ) -> UserCredential:
        """A connected user, with a token the server accepts for that user
        only. ``with_keys`` gives the account public keys already."""
        if oauth1:
            token, secret = f"oauth-token-{user_id}", f"oauth-token-secret-{user_id}"
            self._oauth1[token] = (user_id, secret)
            credential = UserCredential(user_id, oauth_token=token, oauth_token_secret=secret)
        else:
            token = f"access-token-for-user-{user_id}"
            self._bearer[token] = user_id
            credential = UserCredential(user_id, access_token=token)
        self.records.setdefault(user_id, [])
        if with_keys:
            registered = Chat().generate_keypairs().public_key
            self._apply(
                user_id,
                {
                    "public_key": registered.public_key,
                    "signing_public_key": registered.signing_public_key,
                    "identity_public_key_signature": registered.identity_public_key_signature,
                },
            )
        return credential

    def fail(
        self,
        method: str,
        user_id: str,
        status: int,
        *,
        headers: Optional[dict[str, str]] = None,
        body: Optional[dict[str, Any]] = None,
        apply: bool = False,
        times: int = 1,
    ) -> None:
        """Make the next ``times`` ``method`` calls for ``user_id`` answer
        ``status``."""
        queue = self._faults.setdefault((method, user_id), collections.deque())
        for _ in range(times):
            queue.append(_Fault(status, headers or {}, body, apply))

    def count(self, method: str, user_id: Optional[str] = None) -> int:
        return sum(1 for m, u in self.calls if m == method and (user_id is None or u == user_id))

    def _apply(self, user_id: str, public_key: dict[str, Any]) -> dict[str, Any]:
        records = self.records.setdefault(user_id, [])
        record = {
            "public_key": public_key["public_key"],
            "signing_public_key": public_key["signing_public_key"],
            "identity_public_key_signature": public_key["identity_public_key_signature"],
            "public_key_version": str(len(records) + 1),
            "juicebox_config": _juicebox_config(user_id),
            "connected_apps": (
                [{"client_app_id": self.connected_app_id, "owner_id": "1"}]
                if self.connected_app_id
                else []
            ),
        }
        records.append(record)
        return record

    def _authorized_user(self, method: str, url: str, header: str) -> Optional[str]:
        if header.startswith("Bearer "):
            return self._bearer.get(header[len("Bearer ") :])
        if not header.startswith("OAuth "):
            return None
        params = {
            name: urllib.parse.unquote(value)
            for name, value in re.findall(r'(\w+)="([^"]*)"', header)
        }
        user_id, secret = self._oauth1.get(params.get("oauth_token", ""), (None, ""))
        if user_id is None or params.get("oauth_consumer_key") != CONSUMER_KEY:
            return None
        expected = authorization_header(
            method,
            url,
            consumer_key=CONSUMER_KEY,
            consumer_secret=CONSUMER_SECRET,
            token=params["oauth_token"],
            token_secret=secret,
            nonce=params.get("oauth_nonce"),
            timestamp=int(params.get("oauth_timestamp", "0")),
        )
        return user_id if expected == header else None

    def _respond(
        self, method: str, user_id: str, header: str, body: bytes
    ) -> tuple[int, dict, dict]:
        url = f"{self.base_url}/2/users/{user_id}/public_keys"
        with self._lock:
            self.calls.append((method, user_id))
            if self._authorized_user(method, url, header) != user_id:
                return 401, {}, {"title": "Unauthorized", "detail": "Unauthorized"}
            queue = self._faults.get((method, user_id))
            fault = queue.popleft() if queue else None
            if fault and not fault.apply:
                return fault.status, fault.headers, fault.body or {"title": "Injected failure"}
            if method == "GET":
                return 200, {}, {"data": list(self.records.get(user_id, []))}
            try:
                parsed = json.loads(body)
            except ValueError:
                return 400, {}, {"title": "Invalid Request", "detail": "body is not JSON"}
            public_key = parsed.get("public_key") if isinstance(parsed, dict) else None
            if set(parsed) != {"public_key"} or not isinstance(public_key, dict):
                return 400, {}, {"title": "Invalid Request", "detail": "unexpected body fields"}
            if set(public_key) != _REGISTRATION_FIELDS:
                return 400, {}, {"title": "Invalid Request", "detail": "unexpected key fields"}
            if not Chat().verify_key_binding(
                public_key["public_key"],
                public_key["signing_public_key"],
                public_key["identity_public_key_signature"],
            ):
                return 400, {}, {"title": "Invalid Request", "detail": "key binding is invalid"}
            self.registrations.append((user_id, parsed))
            record = self._apply(user_id, public_key)
            if fault:
                return fault.status, fault.headers, fault.body or {"title": "Injected failure"}
            return (
                200,
                {},
                {
                    "data": {
                        "public_key_version": record["public_key_version"],
                        "juicebox_config": record["juicebox_config"],
                    }
                },
            )

    def _handler(self) -> type[BaseHTTPRequestHandler]:
        api = self

        class Handler(BaseHTTPRequestHandler):
            def _serve(self, method: str) -> None:
                match = re.fullmatch(r"/2/users/(\d+)/public_keys", self.path)
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                if not match:
                    status, headers, payload = 404, {}, {"title": "Not Found"}
                else:
                    status, headers, payload = api._respond(
                        method, match.group(1), self.headers.get("Authorization", ""), body
                    )
                encoded = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                for name, value in headers.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(encoded)

            def do_GET(self) -> None:  # noqa: N802
                self._serve("GET")

            def do_POST(self) -> None:  # noqa: N802
                self._serve("POST")

            def log_message(self, *args: Any) -> None:
                pass

        return Handler


class FakeRealm:
    """What the Juicebox realms hold: per realm token, the secret registered
    under a PIN, and the guesses left."""

    def __init__(self) -> None:
        self.stored: dict[str, tuple[bytes, bytes]] = {}
        self.guesses: dict[str, int] = {}
        self.setups: list[str] = []
        self.unlocks: list[str] = []
        #: User ids whose next ``setup`` or ``unlock`` fails, once each.
        self.fail_setup: set[str] = set()
        self.fail_unlock: set[str] = set()
        #: User ids whose stored secret is replaced by another key on setup.
        self.corrupt: set[str] = set()

    def holds(self, user_id: str) -> bool:
        return _realm_token(user_id) in self.stored

    def pin(self, user_id: str) -> bytes:
        return self.stored[_realm_token(user_id)][0]

    def chat_factory(self) -> type[Chat]:
        realm = self

        class RealmChat(Chat):
            def __init__(self, config_json: Optional[str] = None) -> None:
                self._realm_config = config_json

            def update_config(self, config_json: str) -> None:
                super().update_config(config_json)
                self._realm_config = config_json

            def _token(self) -> str:
                if not self._realm_config:
                    raise JuiceboxError("no Juicebox config")
                config = json.loads(self._realm_config)
                return str(config["token_map"][0]["value"]["token"])

            def setup(self, pin):  # type: ignore[override]
                token = self._token()
                user_id = token.rsplit("-", 1)[1]
                realm.setups.append(user_id)
                if user_id in realm.fail_setup:
                    realm.fail_setup.discard(user_id)
                    raise JuiceboxError("realm unavailable")
                secret = bytes(self.export_keys())
                if user_id in realm.corrupt:
                    other = Chat()
                    other.generate_keypairs()
                    secret = bytes(other.export_keys())
                realm.stored[token] = (bytes(pin), secret)
                realm.guesses[token] = 20
                return self.get_public_keys()

            def unlock(self, pin):  # type: ignore[override]
                token = self._token()
                user_id = token.rsplit("-", 1)[1]
                realm.unlocks.append(user_id)
                if user_id in realm.fail_unlock:
                    realm.fail_unlock.discard(user_id)
                    raise JuiceboxError("realm unavailable")
                if token not in realm.stored:
                    raise JuiceboxError("not registered")
                stored_pin, secret = realm.stored[token]
                if bytes(pin) != stored_pin:
                    realm.guesses[token] -= 1
                    raise InvalidPinError("invalid PIN")
                self.import_keys(ImportKeysParams(secret))

        return RealmChat
