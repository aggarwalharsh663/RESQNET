"""Regression tests for versioned key ring, startup validation, blind-index dual lookup, and key rotation."""
import base64
import json
import os
import secrets
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from resqnet.core import RateLimitError, RuleError, Store

REPO_ROOT = Path(__file__).resolve().parent.parent


def _b64_key():
    return "base64:" + base64.b64encode(secrets.token_bytes(32)).decode("ascii")


class KeyRotationAndVersioningTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.tmp.name) / "keyring.db")
        self.k1 = _b64_key()
        self.k2 = _b64_key()
        self.wrong = _b64_key()

    def tearDown(self):
        self.tmp.cleanup()

    def test_startup_validation_rejects_wrong_key_and_missing_historical_key(self):
        s = Store(self.db_path, data_keys={"k1": self.k1}, active_key_id="k1")
        s.submit_report(12.9, 80.1, 10, "+919800001111", "road_crash")
        s.close()

        # Wrong k1 fails fast at startup
        with self.assertRaises(RuleError):
            Store(self.db_path, data_keys={"k1": self.wrong}, active_key_id="k1")

        # Missing required historical k1 fails fast at startup
        with self.assertRaises(RuleError):
            Store(self.db_path, data_keys={"k2": self.k2}, active_key_id="k2")

    def test_rotation_preserves_callbacks_and_blind_index_rate_limit_continuity(self):
        phone = "+919800002222"
        # Submit 2 reports under k1
        s1 = Store(self.db_path, data_keys={"k1": self.k1}, active_key_id="k1")
        c1, _ = s1.submit_report(12.9, 80.1, 10, phone, "road_crash")
        c2, _ = s1.submit_report(12.9, 80.1, 10, phone, "road_crash")
        s1.close()

        # Add k2 as active while keeping k1 for decryption & dual blind-index lookup
        s2 = Store(self.db_path, data_keys={"k1": self.k1, "k2": self.k2}, active_key_id="k2")
        # 3rd report under k2 succeeds; 4th MUST be rate-limited even though first 2 used k1!
        c3, _ = s2.submit_report(12.9, 80.1, 10, phone, "road_crash")
        with self.assertRaises(RateLimitError):
            s2.submit_report(12.9, 80.1, 10, phone, "road_crash")

        # Mixed k1/k2 rows both decrypt properly
        self.assertEqual(s2.get(c1)["callback"], phone)
        self.assertEqual(s2.get(c2)["callback"], phone)
        self.assertEqual(s2.get(c3)["callback"], phone)

        # Rotate existing k1 rows to k2
        migrated = s2.rotate_callback_keys(actor="ops-admin")
        self.assertEqual(migrated, 2)
        for cid in (c1, c2, c3):
            cb, idx = s2.db.execute("SELECT callback, callback_hmac FROM cases WHERE id=?", (cid,)).fetchone()
            self.assertTrue(cb.startswith("v2:aes256gcm:k2:"))
            self.assertTrue(idx.startswith("k2:"))
        s2.close()

        # After rotation, old k1 can be retired and DB opens cleanly with k2 alone
        s3 = Store(self.db_path, data_keys={"k2": self.k2}, active_key_id="k2")
        try:
            self.assertEqual(s3.get(c1)["callback"], phone)
            self.assertEqual(s3.get(c2)["callback"], phone)
            self.assertEqual(s3.get(c3)["callback"], phone)
            # Rate-limit continuity still holds under k2 alone
            with self.assertRaises(RateLimitError):
                s3.submit_report(12.9, 80.1, 10, phone, "road_crash")
            evs = [e for e in s3.events("SYSTEM") if e["action"] == "keys_rotated"]
            self.assertEqual(len(evs), 1)
            self.assertNotIn(self.k1, evs[0]["reason"])
            self.assertNotIn(self.k2, evs[0]["reason"])
        finally:
            s3.close()

    def test_interrupted_rotation_is_resumable_and_cli_works(self):
        s = Store(self.db_path, data_keys={"k1": self.k1}, active_key_id="k1")
        c1, _ = s.submit_report(12.9, 80.1, 10, "+919800003331", "road_crash")
        c2, _ = s.submit_report(12.9, 80.1, 10, "+919800003332", "road_crash")
        s.close()

        # Run rotate_keys.py CLI
        env = dict(os.environ)
        env["RESQNET_DATA_KEYS"] = json.dumps({"k1": self.k1, "k2": self.k2})
        res = subprocess.run(
            [
                sys.executable,
                str(REPO_ROOT / "rotate_keys.py"),
                "--db", self.db_path,
                "--keys-env", "RESQNET_DATA_KEYS",
                "--active-key-id", "k2",
                "--actor", "cli-admin",
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr or res.stdout)
        self.assertIn("Rotated 2 callback record(s)", res.stdout)
        self.assertNotIn(self.k1, res.stdout + res.stderr)
        self.assertNotIn(self.k2, res.stdout + res.stderr)

        # Re-running is a safe idempotent no-op (0 records migrated)
        res2 = subprocess.run(
            [
                sys.executable,
                str(REPO_ROOT / "rotate_keys.py"),
                "--db", self.db_path,
                "--keys-env", "RESQNET_DATA_KEYS",
                "--active-key-id", "k2",
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res2.returncode, 0)
        self.assertIn("Rotated 0 callback record(s)", res2.stdout)


if __name__ == "__main__":
    unittest.main()
