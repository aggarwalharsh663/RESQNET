"""Regression tests for Prompt 8: eliminate weak operator credentials & default prod accounts."""
import http.client
import json
import os
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
import zipfile

import server
from resqnet.core import Store, RuleError


class OperatorAuthHardeningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig_store = server.store
        cls.test_store = Store()
        cls.test_store.provision_account("op-01", "operator", "Operator 01", "Op01!StrongPass#2026")
        cls.test_store.provision_account("op-02", "operator", "Operator 02", "Op02!StrongPass#2026")
        server.store = cls.test_store
        server.limiter.reset()
        server.sessions.reset()
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.test_store.close()
        server.store = cls._orig_store
        server.limiter.reset()
        server.sessions.reset()

    def setUp(self):
        server.limiter.reset()
        with self.test_store.lock:
            self.test_store.db.execute("UPDATE accounts SET failed_attempts=0, locked_until=0")

    def _login(self, actor, passcode):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        payload = json.dumps({"actor": actor, "passcode": passcode}).encode("utf-8")
        conn.request("POST", "/api/auth/login", body=payload, headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, json.loads(data)

    def test_weak_operator_passcode_1_and_common_passwords_rejected(self):
        for weak in ("1", "0", "1111111111", "1234567890", "password123", "op-demo", "operator123"):
            with self.assertRaises(RuleError, msg=f"Should reject weak password {weak!r}"):
                self.test_store.provision_account("op-weak", "operator", "Operator Weak", weak)
            st, data = self._login("Operator 02", weak)
            self.assertEqual(st, 401)
            self.assertEqual(data["error"], "Invalid credentials")

    def test_operators_cannot_impersonate_each_other(self):
        st, _ = self._login("Operator 01", "Op02!StrongPass#2026")
        self.assertEqual(st, 401)
        st, _ = self._login("Operator 02", "Op01!StrongPass#2026")
        self.assertEqual(st, 401)
        st1, d1 = self._login("Operator 01", "Op01!StrongPass#2026")
        st2, d2 = self._login("Operator 02", "Op02!StrongPass#2026")
        self.assertEqual((st1, st2), (200, 200))
        self.assertEqual(d1["account_id"], "op-01")
        self.assertEqual(d2["account_id"], "op-02")

    def test_production_mode_creates_no_default_operator_accounts(self):
        s = Store()
        self.addCleanup(s.close)
        clean_env = {k: v for k, v in os.environ.items() if not k.startswith("RESQNET_PASS_")}
        with patch.dict(os.environ, clean_env, clear=True):
            generated = server.provision_default_accounts(target_store=s, production=True)
        self.assertEqual(generated, [])
        self.assertIsNone(s.get_account("op-01"))
        self.assertIsNone(s.get_account("op-02"))
        self.assertIsNone(s.get_account("resp-sim-07"))
        self.assertIsNone(s.get_account("fac-city"))

    def test_db_migration_never_creates_insecure_default_operator(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "legacy.db"
            s1 = Store(str(db_path))
            s1.provision_account("op-02", "operator", "Operator 02", "Strong!MigratePass#1")
            s1.close()
            # Re-open in production mode with no env vars -> account preserved, no weak default added
            s2 = Store(str(db_path))
            try:
                clean_env = {k: v for k, v in os.environ.items() if not k.startswith("RESQNET_PASS_")}
                with patch.dict(os.environ, clean_env, clear=True):
                    server.provision_default_accounts(target_store=s2, production=True)
                self.assertIsNotNone(s2.authenticate_account("Operator 02", "Strong!MigratePass#1"))
                self.assertIsNone(s2.authenticate_account("Operator 02", "1"))
                self.assertIsNone(s2.get_account("op-01"))
            finally:
                s2.close()

    def test_release_archive_contains_no_hardcoded_operator_secret(self):
        archive = Path("dist/resqnet-release.zip")
        if not archive.is_file():
            import build_release
            build_release.main()
        with zipfile.ZipFile(archive, "r") as zf:
            for name in ("resqnet-poc/server.py", "resqnet-poc/resqnet/core.py", "resqnet-poc/static/app.js"):
                txt = zf.read(name).decode("utf-8")
                self.assertNotIn("op-demo", txt)
                self.assertNotIn("Op02!StrongPass", txt)


if __name__ == "__main__":
    unittest.main()
