"""Offline test of the key-custody example on the real binding (no mocks, no network)."""

import io
import os
import tempfile
import unittest
from unittest import mock

import chat_xdk

import unlock_export_decrypt as example


class UnlockExportDecryptTest(unittest.TestCase):
    def test_self_test_exports_reimports_and_decrypts(self):
        out = io.StringIO()
        example.run_self_test(out)
        self.assertIn("self-test passed", out.getvalue())
        self.assertIn("64-byte blob", out.getvalue())

    def test_decrypt_mode_imports_a_blob_file(self):
        chat = chat_xdk.Chat()
        chat.generate_keypairs()
        blob = chat.export_keys()
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "keys.blob")
            with open(path, "wb") as f:
                f.write(bytes(blob))
            env = {"CHAT_USER_ID": "8001", "CHAT_SIGNING_KEY_VERSION": "1"}
            with mock.patch.dict(os.environ, env, clear=False):
                os.environ.pop("CHAT_EVENT_B64", None)
                out = io.StringIO()
                example.run_decrypt(path, out)
        self.assertIn("decrypted a probe message", out.getvalue())

    def test_export_needs_a_juicebox_config(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("CHAT_JUICEBOX_CONFIG_JSON", None)
            with self.assertRaises(example.FlowError):
                example.run_export(os.path.join(tempfile.gettempdir(), "never-written.blob"))

    def test_output_never_contains_the_pin(self):
        pin = "4815"
        env = {"CHAT_JUICEBOX_CONFIG_JSON": "{}", "CHAT_PIN": pin}
        with mock.patch.dict(os.environ, env, clear=False):
            err = io.StringIO()
            with mock.patch("sys.stderr", err), mock.patch("sys.stdout", io.StringIO()) as out:
                code = example.main(["export", "--out", os.path.join(tempfile.gettempdir(), "never-written.blob")])
        self.assertEqual(code, 1)
        self.assertNotIn(pin, err.getvalue() + out.getvalue())

    def test_zero_overwrites_buffers(self):
        buf = bytearray(b"secret")
        example.zero(buf)
        self.assertEqual(buf, bytearray(6))


if __name__ == "__main__":
    unittest.main()
