"""Tests for production deployment security preflight validation."""
import base64
import json
import secrets
import tempfile
import unittest
from pathlib import Path

from preflight import check_deployment_config
from resqnet.core import Store


def _b64_key():
    return "base64:" + base64.b64encode(secrets.token_bytes(32)).decode("ascii")


class PreflightTests(unittest.TestCase):
    def test_valid_production_config_passes(self):
        k1 = _b64_key()
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "prod.db")
            s = Store(db, data_keys={"k1": k1}, active_key_id="k1")
            s.close()
            env = {
                "RESQNET_ENV": "production",
                "HOST": "127.0.0.1",
                "RESQNET_DB": db,
                "RESQNET_DATA_KEYS": json.dumps({"k1": k1}),
                "RESQNET_ACTIVE_KEY_ID": "k1",
                "RESQNET_COOKIE_SECURE": "1",
                "RESQNET_TRUSTED_PROXIES": "127.0.0.1",
                "RESQNET_TRUSTED_PROXY_HOPS": "1",
            }
            errors, warnings = check_deployment_config(env=env)
            self.assertEqual(errors, [], msg=errors)
            self.assertTrue(len(warnings) >= 1)

    def test_missing_keys_insecure_cookie_memory_db_and_dev_flags_fail(self):
        env = {
            "RESQNET_ENV": "production",
            "RESQNET_DB": ":memory:",
            "RESQNET_COOKIE_SECURE": "0",
            "RESQNET_FAST": "1",
            "RESQNET_ROTATE_PASSWORDS": "1",
            "RESQNET_TRUSTED_PROXY_HOPS": "1",
            "RESQNET_TRUSTED_PROXIES": "",
        }
        errors, _ = check_deployment_config(env=env)
        joined = "\n".join(errors)
        self.assertIn("Missing encryption key", joined)
        self.assertIn("RESQNET_COOKIE_SECURE", joined)
        self.assertIn("RESQNET_DB", joined)
        self.assertIn("RESQNET_FAST=1", joined)
        self.assertIn("RESQNET_ROTATE_PASSWORDS=1", joined)
        self.assertIn("RESQNET_TRUSTED_PROXY_HOPS > 0", joined)

    def test_wrong_key_against_existing_db_fails_preflight(self):
        k1 = _b64_key()
        wrong = _b64_key()
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "prod_wrong.db")
            s = Store(db, data_keys={"k1": k1}, active_key_id="k1")
            s.close()
            env = {
                "RESQNET_ENV": "production",
                "RESQNET_DB": db,
                "RESQNET_DATA_KEYS": json.dumps({"k1": wrong}),
                "RESQNET_ACTIVE_KEY_ID": "k1",
                "RESQNET_COOKIE_SECURE": "1",
            }
            errors, _ = check_deployment_config(env=env)
            self.assertTrue(any("Database key validation failed" in e for e in errors))


if __name__ == "__main__":
    unittest.main()
