"""The X API client: request signing, retries, rate limits, and what it
refuses to do with a user's token."""

from __future__ import annotations

import re
import unittest
import urllib.parse

from xchat_key_setup.oauth1 import authorization_header
from xchat_key_setup.x_api import RateLimited, UserCredential, XApiClient, XApiError

from .support import KeySetupTestCase

try:
    from oauthlib.oauth1 import Client as OAuthlibClient
except ImportError:  # oauthlib is not a dependency; the cross-check is extra.
    OAuthlibClient = None


def _signature(header: str) -> str:
    return urllib.parse.unquote(re.search(r'oauth_signature="([^"]*)"', header).group(1))


class OAuth1Signing(unittest.TestCase):
    # (method, url, consumer key, consumer secret, token, token secret, nonce,
    # timestamp, expected signature). The expected values were produced by
    # oauthlib for the same inputs.
    VECTORS = [
        (
            "GET",
            "https://api.x.com/2/users/1001/public_keys",
            "ck-example",
            "cs-example",
            "tok-example",
            "toksec-example",
            "nonce123",
            1700000000,
            "XfE2wWidRmv2egJxMTOQBWVunz4=",
        ),
        (
            "POST",
            "https://api.x.com/2/users/1001/public_keys",
            "ck-example",
            "cs-example",
            "tok-example",
            "toksec-example",
            "nonce123",
            1700000000,
            "ONM22OZx2jQol8jbnmgKcq8j9iE=",
        ),
        (
            "GET",
            "http://127.0.0.1:8080/2/users/7/public_keys?a=b%20c&z=%2B",
            "c k",
            "c&s",
            "t/o=k",
            "s+ec ret",
            "n",
            1,
            "y8t4N8mpvQ8frk3bDozy0ldhovc=",
        ),
        (
            "GET",
            "HTTPS://API.X.com:443/2/users/7/public_keys",
            "ck",
            "cs",
            "t",
            "s",
            "n",
            5,
            "X5grMtvAS3iPrbt0tZcluGhEv0I=",
        ),
    ]

    def sign(self, vector):
        method, url, consumer_key, consumer_secret, token, token_secret, nonce, timestamp, _ = (
            vector
        )
        return authorization_header(
            method,
            url,
            consumer_key=consumer_key,
            consumer_secret=consumer_secret,
            token=token,
            token_secret=token_secret,
            nonce=nonce,
            timestamp=timestamp,
        )

    def test_known_signatures(self):
        for vector in self.VECTORS:
            with self.subTest(url=vector[1], method=vector[0]):
                self.assertEqual(_signature(self.sign(vector)), vector[-1])

    @unittest.skipIf(OAuthlibClient is None, "oauthlib is not installed")
    def test_signatures_match_oauthlib(self):
        for vector in self.VECTORS:
            method, url, consumer_key, consumer_secret, token, token_secret, nonce, timestamp, _ = (
                vector
            )
            client = OAuthlibClient(
                consumer_key,
                client_secret=consumer_secret,
                resource_owner_key=token,
                resource_owner_secret=token_secret,
                nonce=nonce,
                timestamp=str(timestamp),
            )
            _, headers, _ = client.sign(url, http_method=method)
            with self.subTest(url=url, method=method):
                self.assertEqual(
                    _signature(self.sign(vector)), _signature(headers["Authorization"])
                )

    def test_each_request_gets_a_fresh_nonce(self):
        arguments = dict(consumer_key="ck", consumer_secret="cs", token="t", token_secret="s")
        first = authorization_header("GET", "https://api.x.com/2/users/1/public_keys", **arguments)
        second = authorization_header("GET", "https://api.x.com/2/users/1/public_keys", **arguments)

        self.assertNotEqual(first, second)

    def test_the_header_carries_no_secret(self):
        header = self.sign(self.VECTORS[0])

        self.assertNotIn("cs-example", header)
        self.assertNotIn("toksec-example", header)


class Client(KeySetupTestCase):
    def test_an_account_without_keys_reads_as_an_empty_list(self):
        user = self.api.add_user("1001")

        self.assertEqual(self.client().get_public_keys(user), [])

    def test_an_account_with_keys_returns_its_records(self):
        user = self.api.add_user("1001", with_keys=True)

        records = self.client().get_public_keys(user)

        self.assertEqual(records, self.api.records["1001"])

    def test_a_read_is_retried_on_a_server_error_with_backoff(self):
        user = self.api.add_user("1001")
        self.api.fail("GET", "1001", 500, times=2)

        self.assertEqual(self.client().get_public_keys(user), [])
        self.assertEqual(self.sleeps, [1.0, 2.0])
        self.assertEqual(self.api.count("GET", "1001"), 3)

    def test_a_read_gives_up_after_its_retries(self):
        user = self.api.add_user("1001")
        self.api.fail("GET", "1001", 500, times=3)

        with self.assertRaises(XApiError) as raised:
            self.client().get_public_keys(user)

        self.assertEqual(raised.exception.status, 500)
        self.assertEqual(self.api.count("GET", "1001"), 3)

    def test_a_client_error_on_a_read_is_not_retried(self):
        user = self.api.add_user("1001")
        self.api.fail("GET", "1001", 403, body={"title": "Forbidden", "detail": "no dm scope"})

        with self.assertRaises(XApiError) as raised:
            self.client().get_public_keys(user)

        self.assertIn("HTTP 403 (Forbidden: no dm scope)", str(raised.exception))
        self.assertEqual(self.api.count("GET", "1001"), 1)

    def test_a_rate_limited_read_waits_for_a_near_reset(self):
        user = self.api.add_user("1001")
        self.api.fail(
            "GET",
            "1001",
            429,
            headers={"x-rate-limit-reset": "1060", "x-rate-limit-remaining": "0"},
        )

        records = self.client(clock=lambda: 1000.0).get_public_keys(user)

        self.assertEqual(records, [])
        self.assertEqual(self.sleeps, [61.0])

    def test_a_rate_limited_read_with_a_far_reset_raises(self):
        user = self.api.add_user("1001")
        self.api.fail(
            "GET",
            "1001",
            429,
            headers={"x-user-limit-24hour-reset": "50000", "x-user-limit-24hour-remaining": "0"},
        )

        with self.assertRaises(RateLimited) as raised:
            self.client(clock=lambda: 1000.0).get_public_keys(user)

        self.assertEqual(raised.exception.reset_epoch, 50000)
        self.assertEqual(self.sleeps, [])

    def test_a_registration_is_sent_once_whatever_the_answer(self):
        user = self.api.add_user("1001")
        for status in (500, 429):
            self.api.fail("POST", "1001", status)
            with self.subTest(status=status), self.assertRaises(XApiError):
                self.client().add_public_key(user, {"public_key": {}})

        self.assertEqual(self.api.count("POST", "1001"), 2)
        self.assertEqual(self.sleeps, [])

    def test_a_redirect_is_not_followed(self):
        user = self.api.add_user("1001")
        self.api.add_user("1002")
        self.api.fail(
            "GET",
            "1001",
            302,
            headers={"Location": f"{self.api.base_url}/2/users/1002/public_keys"},
        )

        with self.assertRaises(XApiError) as raised:
            self.client().get_public_keys(user)

        self.assertEqual(raised.exception.status, 302)
        self.assertEqual(self.api.calls, [("GET", "1001")])

    def test_errors_do_not_carry_the_token(self):
        user = UserCredential("1001", access_token="a-token-the-server-does-not-know")

        with self.assertRaises(XApiError) as raised:
            self.client().get_public_keys(user)

        self.assertNotIn(user.access_token, str(raised.exception))
        self.assertNotIn(user.access_token, repr(user))

    def test_the_base_url_must_be_https_unless_it_is_loopback(self):
        for url in ("http://api.x.com", "ftp://api.x.com", "http://10.0.0.5:8080"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                XApiClient(base_url=url)
        for url in ("https://api.x.com", "http://127.0.0.1:9000", "http://localhost:9000"):
            with self.subTest(url=url):
                XApiClient(base_url=url)

    def test_an_unreachable_server_is_an_error_without_a_status(self):
        user = self.api.add_user("1001")
        client = XApiClient(base_url="http://127.0.0.1:9", sleep=self.sleeps.append, timeout=2)

        with self.assertRaises(XApiError) as raised:
            client.get_public_keys(user)

        self.assertIsNone(raised.exception.status)
        self.assertEqual(self.sleeps, [1.0, 2.0])


if __name__ == "__main__":
    unittest.main()
