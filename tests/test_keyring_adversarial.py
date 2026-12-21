"""Adversarial tests for keyring parsing, key_id hygiene, passphrase floor, and rotation safety."""
import base64
import secrets
import tempfile
import unittest
from pathlib import Path

from resqnet.core import RuleError, Store, derive_callback_keys, parse_keyring_json


def _b64_key():
    return "base64:" + base64.b64encode(secrets.token_bytes(32)).decode("ascii")


class KeyringAdversarialTests(unittest.TestCase):
    def test_duplicate_key_ids_in_json_rejected(self):
        raw = f'{{"k1":"{_b64_key()}","k1":"{_b64_key()}"}}'
        with self.assertRaises(RuleError):
            parse_keyring_json(raw)

    def test_malformed_unicode_whitespace_and_oversized_keyrings_rejected(self):
        k1 = _b64_key()
        for bad in (
            "",
            "[]",
            "{}",
            '{"": "' + k1 + '"}',
            '{" k1 ": "' + k1 + '"}',
            '{"k:1": "' + k1 + '"}',
            '{"kün": "' + k1 + '"}',
            '{"k1": ""}',
            '{"k1": 123}',
            '{"k1": "' + ("a" * 20000) + '"}',
        ):
            with self.assertRaises(RuleError, msg=f"Should reject {bad[:40]!r}"):
                parse_keyring_json(bad)

    def test_short_weak_passphrase_rejected(self):
        for weak in ("abc", "short-pass", "123456789012345"):
            with self.assertRaises(RuleError):
                derive_callback_keys(weak, key_id="k1")
        # 16+ char passphrase accepted
        ek, ik = derive_callback_keys("this-is-a-strong-passphrase-2026", key_id="k1")
        self.assertEqual(len(ek), 32)
        self.assertEqual(len(ik), 32)
        self.assertNotEqual(ek, ik)

    def test_whitespace_padded_key_id_rejected_by_store(self):
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "ws.db")
            k1 = _b64_key()
            with self.assertRaises(RuleError):
                Store(db, data_keys={"k1": k1, " k1 ": k1})

    def test_corrupted_key_check_record_fails_startup_safely(self):
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "kc.db")
            k1 = _b64_key()
            s = Store(db, data_keys={"k1": k1}, active_key_id="k1")
            with s.lock:
                with s._tx():
                    s.db.execute("UPDATE key_checks SET check_value='v2:aes256gcm:k1:bad:data' WHERE key_id='k1'")
            s.close()

            with self.assertRaises(RuleError):
                Store(db, data_keys={"k1": k1}, active_key_id="k1")


if __name__ == "__main__":
    unittest.main()
