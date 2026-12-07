"""The connector interface: Juicebox pacing, the directory example, a
partner-written connector, and several connectors side by side."""

from __future__ import annotations

import base64
import stat
import unittest

from chat_xdk import Chat, ImportKeysParams

from xchat_key_setup.connectors import (
    ConnectorError,
    DirectoryConnector,
    JuiceboxConnector,
    KeyMaterial,
    KeyStorageConnector,
    load_connector,
)
from xchat_key_setup.pins import GeneratedPins
from xchat_key_setup.runner import Status

from .support import KeySetupTestCase


class MemoryConnector(KeyStorageConnector):
    """A connector as a partner would write one, storing in a dict. Also the
    ``module:Class`` target of the loader test."""

    name = "memory"
    vault: dict[str, bytes] = {}
    fail_next_store = False

    def store(self, key: KeyMaterial) -> None:
        if type(self).fail_next_store:
            type(self).fail_next_store = False
            raise ConnectorError("vault unavailable")
        self.vault[key.user_id] = bytes(key.export_keys())

    def verify(self, key: KeyMaterial) -> None:
        if not key.matches(self.vault.get(key.user_id, b"")):
            raise ConnectorError("vault does not hold the registered key")


class NotAConnector:
    pass


class Directory(KeySetupTestCase):
    def test_the_directory_connector_stores_a_private_file_holding_the_registered_key(self):
        user = self.api.add_user("1001")
        root = self.tmp / "keys"

        results = self.run_setup([user], connectors=[DirectoryConnector(root)])

        self.assertEqual(results["1001"].status, Status.SET_UP)
        self.assertEqual(results["1001"].stored_in, ["directory"])
        stored = root / "1001.1.key"
        self.assertEqual(stat.S_IMODE(stored.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o700)
        chat = Chat()
        chat.import_keys(ImportKeysParams(base64.b64decode(stored.read_text())))
        self.assertTrue(chat.matches_registered_key(self.api.records["1001"][0]["public_key"]))
        self.assertFalse(self.key_file("1001").exists())
        # Juicebox was not asked for, so no PIN exists and no realm was used.
        self.assertFalse(self.pins_path.exists())
        self.assertEqual(self.realm.setups, [])

    def test_it_refuses_to_overwrite_a_different_key(self):
        user = self.api.add_user("1001")
        root = self.tmp / "keys"
        root.mkdir()
        other = Chat()
        other.generate_keypairs()
        (root / "1001.1.key").write_bytes(base64.b64encode(bytes(other.export_keys())))

        results = self.run_setup([user], connectors=[DirectoryConnector(root)])

        self.assertEqual(results["1001"].stage, "store:directory")
        self.assertIn("different key", results["1001"].detail)
        self.assertTrue(self.key_file("1001").exists())

    def test_a_dry_run_does_not_create_the_directory(self):
        user = self.api.add_user("1001")
        root = self.tmp / "keys"

        self.run_setup([user], connectors=[DirectoryConnector(root)], dry_run=True)

        self.assertFalse(root.exists())

    def test_an_unusable_directory_stops_the_run_before_any_user(self):
        user = self.api.add_user("1001")
        blocker = self.tmp / "file"
        blocker.write_text("")

        with self.assertRaises(ConnectorError):
            self.run_setup([user], connectors=[DirectoryConnector(blocker / "keys")])

        self.assertEqual(self.api.count("GET"), 0)


class SideBySide(KeySetupTestCase):
    def setUp(self):
        super().setUp()
        MemoryConnector.vault = {}
        MemoryConnector.fail_next_store = False

    def test_keys_go_to_every_connector(self):
        user = self.api.add_user("1001")

        results = self.run_setup(
            [user],
            connectors=[self.juicebox(), DirectoryConnector(self.tmp / "keys"), MemoryConnector()],
        )

        self.assertEqual(results["1001"].stored_in, ["juicebox", "directory", "memory"])
        self.assert_recoverable("1001")
        self.assertTrue((self.tmp / "keys" / "1001.1.key").exists())
        self.assertIn("1001", MemoryConnector.vault)

    def test_the_local_keys_stay_until_every_connector_has_them(self):
        user = self.api.add_user("1001")
        MemoryConnector.fail_next_store = True
        connectors = [self.juicebox(), MemoryConnector()]

        first = self.run_setup([user], connectors=connectors)

        self.assertEqual(first["1001"].stage, "store:memory")
        self.assertTrue(self.realm.holds("1001"))
        self.assertTrue(self.key_file("1001").exists())

        second = self.run_setup([user], connectors=connectors)

        self.assertEqual(second["1001"].status, Status.SET_UP)
        self.assertEqual(second["1001"].stored_in, ["juicebox", "memory"])
        self.assertEqual(self.api.count("POST", "1001"), 1)
        self.assertFalse(self.key_file("1001").exists())
        self.assert_recoverable("1001")


class Juicebox(KeySetupTestCase):
    def test_realm_round_trips_are_paced(self):
        now = [100.0]
        waits = []

        def sleep(seconds):
            waits.append(seconds)
            now[0] += seconds

        connector = JuiceboxConnector(
            GeneratedPins(self.pins_path),
            chat_factory=self.chat_factory,
            min_interval=2.5,
            clock=lambda: now[0],
            sleep=sleep,
        )
        users = [self.api.add_user("1001"), self.api.add_user("1002")]

        self.run_setup(users, connectors=[connector])

        # Two users, a setup and an unlock each: three gaps between four calls.
        self.assertEqual(waits, [2.5, 2.5, 2.5])


class Loader(unittest.TestCase):
    def juicebox(self):
        return JuiceboxConnector(GeneratedPins("unused.csv"))

    def test_the_built_in_names(self):
        self.assertIsInstance(load_connector("juicebox", juicebox=self.juicebox), JuiceboxConnector)
        self.assertIsInstance(
            load_connector("directory:/tmp/keys", juicebox=self.juicebox), DirectoryConnector
        )

    def test_a_partner_connector_is_loaded_by_module_and_class(self):
        connector = load_connector("tests.test_connectors:MemoryConnector", juicebox=self.juicebox)

        self.assertEqual(connector.name, "memory")

    def test_bad_specs_are_refused(self):
        for spec in (
            "vault",
            "directory:",
            "no_such_module:Connector",
            "tests.test_connectors:Missing",
            "tests.test_connectors:NotAConnector",
        ):
            with self.subTest(spec=spec):
                with self.assertRaises(ConnectorError):
                    load_connector(spec, juicebox=self.juicebox)


if __name__ == "__main__":
    unittest.main()
