"""OAuth 1.0a request signing (HMAC-SHA1) for X API calls.

Enterprise apps often hold OAuth 1.0a user tokens. The X API accepts them on
the public-key routes while the app has the "Read, Write and Direct Messages"
permission. Only the URL's query parameters and the ``oauth_*`` parameters are
signed: the calls this tool makes send JSON bodies, which OAuth 1.0a leaves
out of the signature.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time
import urllib.parse
from typing import Optional


def _percent_encode(value: str) -> str:
    return urllib.parse.quote(str(value), safe="-._~")


def _base_url(url: str) -> str:
    """The URL as OAuth signs it: lowercase scheme and host, default port and
    query removed."""
    parts = urllib.parse.urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    default_port = {"http": 80, "https": 443}.get(scheme)
    if parts.port and parts.port != default_port:
        host = f"{host}:{parts.port}"
    return f"{scheme}://{host}{parts.path or '/'}"


def authorization_header(
    method: str,
    url: str,
    *,
    consumer_key: str,
    consumer_secret: str,
    token: str,
    token_secret: str,
    nonce: Optional[str] = None,
    timestamp: Optional[int] = None,
) -> str:
    """The ``Authorization`` header value for one request.

    ``nonce`` and ``timestamp`` are for tests; leave them out and each call
    gets a fresh nonce and the current time.
    """
    oauth_params = {
        "oauth_consumer_key": consumer_key,
        "oauth_nonce": nonce or secrets.token_hex(16),
        "oauth_signature_method": "HMAC-SHA1",
        "oauth_timestamp": str(timestamp if timestamp is not None else int(time.time())),
        "oauth_token": token,
        "oauth_version": "1.0",
    }
    query = urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query, keep_blank_values=True)
    signed = sorted(
        (_percent_encode(name), _percent_encode(value))
        for name, value in [*query, *oauth_params.items()]
    )
    parameter_string = "&".join(f"{name}={value}" for name, value in signed)
    base_string = "&".join(
        [method.upper(), _percent_encode(_base_url(url)), _percent_encode(parameter_string)]
    )
    signing_key = f"{_percent_encode(consumer_secret)}&{_percent_encode(token_secret)}"
    digest = hmac.new(signing_key.encode(), base_string.encode(), hashlib.sha1).digest()
    oauth_params["oauth_signature"] = base64.b64encode(digest).decode()
    return "OAuth " + ", ".join(
        f'{_percent_encode(name)}="{_percent_encode(value)}"'
        for name, value in sorted(oauth_params.items())
    )
