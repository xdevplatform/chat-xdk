"""The fixture the test modules share: a fake X API, a fake Juicebox realm, a
temp directory, and a runner wired to them with the real SDK."""

from __future__ import annotations

import base64
import io
import json
import logging
import shutil
import tempfile
import unittest
from pathlib import Path
from typing import Any, Iterable, Optional, Sequence

from xchat_key_setup.connectors import JuiceboxConnector, KeyStorageConnector
from xchat_key_setup.pins import GeneratedPins, PinPolicy, PinProvider
from xchat_key_setup.runner import KeySetupRunner, UserResult
from xchat_key_setup.state import StateStore
from xchat_key_setup.x_api import UserCredential, XApiClient

from .fakes import CONSUMER_KEY, CONSUMER_SECRET, FakeRealm, FakeXApi


class KeySetupTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="xchat-key-setup-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.api = FakeXApi()
        self.addCleanup(self.api.close)
        self.realm = FakeRealm()
        self.chat_factory = self.realm.chat_factory()
        self.state_dir = self.tmp / "state"
        self.state = StateStore(self.state_dir)
        self.pins_path = self.tmp / "pins.csv"
        self.sleeps: list[float] = []
        self.log_output = io.StringIO()
        self.logger = logging.getLogger(f"xchat_key_setup.test.{id(self)}")
        self.logger.handlers[:] = [logging.StreamHandler(self.log_output)]
        self.logger.setLevel(logging.DEBUG)
        self.logger.propagate = False

    def client(self, **kwargs: Any) -> XApiClient:
        kwargs.setdefault("sleep", self.sleeps.append)
        return XApiClient(
            base_url=self.api.base_url,
            consumer_key=CONSUMER_KEY,
            consumer_secret=CONSUMER_SECRET,
            **kwargs,
        )

    def juicebox(
        self, pins: Optional[PinProvider] = None, pin_policy: PinPolicy = PinPolicy.X_APP
    ) -> JuiceboxConnector:
        return JuiceboxConnector(
            pins or GeneratedPins(self.pins_path),
            pin_policy=pin_policy,
            chat_factory=self.chat_factory,
            min_interval=0,
        )

    def run_setup(
        self,
        users: Iterable[UserCredential],
        *,
        connectors: Optional[Sequence[KeyStorageConnector]] = None,
        **kwargs: Any,
    ) -> dict[str, UserResult]:
        runner = KeySetupRunner(
            api=self.client(),
            state=self.state,
            connectors=connectors if connectors is not None else [self.juicebox()],
            chat_factory=self.chat_factory,
            confirm_delay=0,
            sleep=self.sleeps.append,
            logger=self.logger,
            **kwargs,
        )
        return {result.user_id: result for result in runner.run(users)}

    def key_file(self, user_id: str) -> Path:
        return self.state_dir / f"{user_id}.key"

    def assert_recoverable(self, user_id: str) -> None:
        """The realm holds the account's registered key under the PIN on the
        handoff file."""
        pin = GeneratedPins(self.pins_path).pin_for(user_id)
        self.assertEqual(self.realm.pin(user_id), bytes(pin))
        record = self.api.records[user_id][-1]
        recovered = self.chat_factory(_config_json(record))
        recovered.unlock(pin)
        self.assertTrue(recovered.matches_registered_key(record["public_key"]))

    def secret_strings(self, users: Iterable[UserCredential]) -> list[str]:
        """Every form a secret could take in text output: the users' tokens,
        and each private-key blob the realm holds as base64 and hex."""
        secrets = [secret for user in users for secret in user.secrets()]
        for _pin, blob in self.realm.stored.values():
            secrets += [base64.b64encode(blob).decode(), blob.hex()]
        return secrets


def _config_json(record: dict[str, Any]) -> str:
    return json.dumps(record["juicebox_config"])
