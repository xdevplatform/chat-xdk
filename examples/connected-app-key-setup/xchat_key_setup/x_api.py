"""The two X API routes this tool calls, with each user's own token.

``GET /2/users/{id}/public_keys`` reads a user's X Chat public keys and
``POST /2/users/{id}/public_keys`` registers one. Both need user-context
authentication: an OAuth 2.0 user access token (``dm.read`` and ``dm.write``)
or an OAuth 1.0a user token from an app with "Read, Write and Direct
Messages".

Tokens go only into the ``Authorization`` header. No error raised here
carries a header, a token or a request body.
"""

from __future__ import annotations

import email.message
import ipaddress
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from .oauth1 import authorization_header

DEFAULT_BASE_URL = "https://api.x.com"


class XApiError(Exception):
    """An X API call failed. ``status`` is the HTTP status, or ``None`` when
    no response arrived."""

    def __init__(self, message: str, status: Optional[int] = None) -> None:
        super().__init__(message)
        self.status = status


class RateLimited(XApiError):
    """HTTP 429. ``reset_epoch`` is when the limit resets, when the response
    says so."""

    def __init__(self, message: str, reset_epoch: Optional[int] = None) -> None:
        super().__init__(message, status=429)
        self.reset_epoch = reset_epoch


@dataclass(frozen=True)
class UserCredential:
    """One connected user and the token your app holds for them.

    Give ``access_token`` for OAuth 2.0, or ``oauth_token`` and
    ``oauth_token_secret`` for OAuth 1.0a.
    """

    user_id: str
    access_token: Optional[str] = field(default=None, repr=False)
    oauth_token: Optional[str] = field(default=None, repr=False)
    oauth_token_secret: Optional[str] = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if not self.user_id.isdigit():
            raise ValueError("user_id must be a numeric X user id")
        oauth1 = bool(self.oauth_token and self.oauth_token_secret)
        if bool(self.access_token) == oauth1:
            raise ValueError(
                f"user {self.user_id}: give either access_token (OAuth 2.0) or "
                "oauth_token and oauth_token_secret (OAuth 1.0a)"
            )

    @property
    def uses_oauth1(self) -> bool:
        return not self.access_token

    def secrets(self) -> list[str]:
        """The secret values this credential holds, for log scrubbing."""
        return [s for s in (self.access_token, self.oauth_token, self.oauth_token_secret) if s]


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """A redirect would resend the user's token to another URL, so none is
    followed: the 3xx surfaces as an error."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        return None


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _problem_summary(body: bytes) -> str:
    """The title and detail of an X API error body, without echoing anything
    else from it."""
    try:
        parsed = json.loads(body.decode("utf-8", "replace") or "{}")
    except ValueError:
        return ""
    if not isinstance(parsed, dict):
        return ""
    sources = [parsed]
    errors = parsed.get("errors")
    if isinstance(errors, list) and errors and isinstance(errors[0], dict):
        sources.append(errors[0])
    parts = [
        str(source[name])
        for source in sources
        for name in ("title", "detail", "message")
        if source.get(name)
    ]
    return ": ".join(dict.fromkeys(parts))[:300]


def _header_int(headers: email.message.Message, name: str) -> Optional[int]:
    value = headers.get(name)
    try:
        return int(value) if value is not None else None
    except ValueError:
        return None


class XApiClient:
    """A small client for the public-key routes.

    Reads retry a few times on a 5xx or a network error, and wait out a 429
    when the reset is at most ``max_rate_limit_wait`` seconds away. The
    registration write is sent once: whether a failed write applied is settled
    by reading the account's keys again, not by sending it twice.
    """

    def __init__(
        self,
        *,
        base_url: str = DEFAULT_BASE_URL,
        consumer_key: Optional[str] = None,
        consumer_secret: Optional[str] = None,
        timeout: float = 30.0,
        read_retries: int = 2,
        max_rate_limit_wait: float = 900.0,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.time,
    ) -> None:
        parts = urllib.parse.urlsplit(base_url)
        if parts.scheme != "https" and not (
            parts.scheme == "http" and _is_loopback(parts.hostname or "")
        ):
            raise ValueError("the API base URL must be https (http is allowed for localhost only)")
        self._base_url = base_url.rstrip("/")
        self._consumer_key = consumer_key
        self._consumer_secret = consumer_secret
        self._timeout = timeout
        self._read_retries = read_retries
        self._max_rate_limit_wait = max_rate_limit_wait
        self._sleep = sleep
        self._clock = clock
        self._opener = urllib.request.build_opener(_NoRedirects)

    def get_public_keys(self, credential: UserCredential) -> list[dict[str, Any]]:
        """The user's public-key records; an empty list when the account has
        none.

        Only a successful answer with no records means "no keys". An answer
        that carries ``errors`` and no records raises, so a user whose keys
        could not be read is never taken for a user without keys.
        """
        path = f"/2/users/{credential.user_id}/public_keys"
        body = self._send_read(credential, path)
        data = body.get("data")
        if data is None:
            data = []
        elif isinstance(data, dict):
            data = [data]
        if not isinstance(data, list):
            raise XApiError("public keys lookup returned an unexpected body", status=200)
        records = [record for record in data if isinstance(record, dict)]
        if not records and body.get("errors"):
            summary = _problem_summary(json.dumps(body).encode())
            raise XApiError(f"public keys lookup returned errors: {summary}", status=200)
        return records

    def add_public_key(
        self, credential: UserCredential, registration: dict[str, Any]
    ) -> dict[str, Any]:
        """Register ``registration`` (the ``{"public_key": {...}}`` body) and
        return the response's ``data``."""
        path = f"/2/users/{credential.user_id}/public_keys"
        body = self._request(credential, "POST", path, registration)
        data = body.get("data")
        if isinstance(data, list):
            data = data[0] if data else {}
        return data if isinstance(data, dict) else {}

    def _send_read(self, credential: UserCredential, path: str) -> dict[str, Any]:
        failures = 0
        rate_limit_waits = 0
        while True:
            try:
                return self._request(credential, "GET", path, None)
            except RateLimited as limited:
                wait = self._wait_for(limited)
                if wait is None or rate_limit_waits >= 2:
                    raise
                rate_limit_waits += 1
                self._sleep(wait)
            except XApiError as err:
                transient = err.status is None or err.status >= 500
                if not transient or failures >= self._read_retries:
                    raise
                failures += 1
                self._sleep(float(2 ** (failures - 1)))

    def _wait_for(self, limited: RateLimited) -> Optional[float]:
        """Seconds to wait before retrying a rate-limited read, or ``None``
        when the reset is unknown or further off than the caller allows."""
        if limited.reset_epoch is None:
            return None
        wait = max(0.0, limited.reset_epoch - self._clock()) + 1.0
        return wait if wait <= self._max_rate_limit_wait else None

    def _authorization(self, credential: UserCredential, method: str, url: str) -> str:
        if not credential.uses_oauth1:
            return f"Bearer {credential.access_token}"
        if not (self._consumer_key and self._consumer_secret):
            raise XApiError(
                "OAuth 1.0a tokens need the app's consumer key and secret "
                "(X_CONSUMER_KEY and X_CONSUMER_SECRET)"
            )
        return authorization_header(
            method,
            url,
            consumer_key=self._consumer_key,
            consumer_secret=self._consumer_secret,
            token=credential.oauth_token or "",
            token_secret=credential.oauth_token_secret or "",
        )

    def _request(
        self,
        credential: UserCredential,
        method: str,
        path: str,
        json_body: Optional[dict[str, Any]],
    ) -> dict[str, Any]:
        url = self._base_url + path
        headers = {
            "Authorization": self._authorization(credential, method, url),
            "Accept": "application/json",
            "User-Agent": "xchat-key-setup",
        }
        data = None
        if json_body is not None:
            data = json.dumps(json_body).encode()
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        label = f"{method} {path}"
        try:
            with self._opener.open(request, timeout=self._timeout) as response:
                raw = response.read()
        except urllib.error.HTTPError as err:
            summary = _problem_summary(err.read() or b"")
            message = f"{label} returned HTTP {err.code}" + (f" ({summary})" if summary else "")
            if err.code == 429:
                raise RateLimited(message, self._reset_epoch(err.headers)) from None
            raise XApiError(message, status=err.code) from None
        except (urllib.error.URLError, OSError) as err:
            reason = getattr(err, "reason", err)
            raise XApiError(f"{label} failed: {type(reason).__name__}") from None
        try:
            parsed = json.loads(raw.decode("utf-8") or "{}")
        except ValueError:
            raise XApiError(f"{label} returned a body that is not JSON", status=200) from None
        if not isinstance(parsed, dict):
            raise XApiError(f"{label} returned an unexpected body", status=200)
        return parsed

    def _reset_epoch(self, headers: email.message.Message) -> Optional[int]:
        """When a 429's limit resets: the latest reset among the limit
        windows that are used up, or ``retry-after`` from now."""
        resets = []
        for window in ("x-rate-limit", "x-user-limit-24hour", "x-app-limit-24hour"):
            reset = _header_int(headers, f"{window}-reset")
            remaining = _header_int(headers, f"{window}-remaining")
            if reset is not None and remaining in (None, 0):
                resets.append(reset)
        if resets:
            return max(resets)
        retry_after = _header_int(headers, "retry-after")
        if retry_after is not None:
            return int(self._clock()) + retry_after
        return None
