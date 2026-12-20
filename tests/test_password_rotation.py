"""Regression tests for persistent password rotation and RESQNET_PASS_* config changes."""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import server
from resqnet.core import ForbiddenError, NotFoundError, RuleError, Store

REPO_ROOT = Path(__file__).resolve().parent.parent


class PasswordRotationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.tmp.name) / "persistent.db")
        self.env_patch = mock.patch.dict(os.environ, {
            "RESQNET_PASS_OP_01": "InitialOpPass!2026",
            "RESQNET_PASS_OP_02": "InitialOp2Pass!2026",
            "RESQNET_PASS_SIM_07": "InitialSim07!2026",
            "RESQNET_PASS_SIM_03": "InitialSim03!2026",
            "RESQNET_PASS_FAC_CITY": "InitialFacCity!2026",
            "RESQNET_PASS_FAC_NORTH": "InitialFacNorth!2026",
        }, clear=False)
        self.env_patch.start()
        self.addCleanup(self.env_patch.stop)
        self.addCleanup(self.tmp.cleanup)

    def _open_store(self):
        s = Store(self.db_path)
        self.addCleanup(s.close)
        return s

    def test_fresh_db_provisioning_sets_version_and_source(self):
        s = self._open_store()
        server.provision_default_accounts(s, production=False, rotate_from_env=False)
        acct = s.get_account("op-01")
        self.assertIsNotNone(acct)
        self.assertEqual(acct["password_version"], 1)
        self.assertEqual(acct["credential_source"], "provisioned")
        self.assertTrue(s.account_password_matches("op-01", "InitialOpPass!2026"))

    def test_changing_env_on_existing_db_retains_old_password_and_warns_by_default(self):
        s = self._open_store()
        server.provision_default_accounts(s, production=False, rotate_from_env=False)
        s.close()

        with mock.patch.dict(os.environ, {"RESQNET_PASS_OP_01": "RotatedOpPass!2026"}, clear=False):
            s2 = self._open_store()
            warnings_before = list(server._PASSWORD_DRIFT_WARNINGS)
            with mock.patch.object(server, "_PASSWORD_DRIFT_WARNINGS", []):
                server.provision_default_accounts(s2, production=False, rotate_from_env=False)
            self.assertEqual(list(server._PASSWORD_DRIFT_WARNINGS), warnings_before)

            # Old password still works; new env password is NOT silently applied
            self.assertTrue(s2.account_password_matches("op-01", "InitialOpPass!2026"))
            self.assertFalse(s2.account_password_matches("op-01", "RotatedOpPass!2026"))
            self.assertEqual(s2.get_account("op-01")["password_version"], 1)
            self.assertEqual(s2.get_account("op-01")["credential_source"], "provisioned")

            # Verify drift warning is recorded when using default store path
            orig_store = server.store
            orig_warnings = list(server._PASSWORD_DRIFT_WARNINGS)
            try:
                server.store = s2
                server.provision_default_accounts(None, production=False, rotate_from_env=False)
                self.assertIn(("op-01", "RESQNET_PASS_OP_01"), server._PASSWORD_DRIFT_WARNINGS)
            finally:
                server.store = orig_store
                server._PASSWORD_DRIFT_WARNINGS[:] = orig_warnings

    def test_restart_with_unchanged_env_keeps_version_one(self):
        s = self._open_store()
        server.provision_default_accounts(s, production=False, rotate_from_env=False)
        s.close()

        s2 = self._open_store()
        orig_store = server.store
        orig_warnings = list(server._PASSWORD_DRIFT_WARNINGS)
        try:
            server.store = s2
            server.provision_default_accounts(None, production=False, rotate_from_env=False)
            self.assertEqual(server._PASSWORD_DRIFT_WARNINGS, [])
        finally:
            server.store = orig_store
            server._PASSWORD_DRIFT_WARNINGS[:] = orig_warnings

        self.assertEqual(s2.get_account("op-01")["password_version"], 1)
        self.assertTrue(s2.account_password_matches("op-01", "InitialOpPass!2026"))

    def test_restart_with_explicit_env_rotation_replaces_password_and_revokes_session(self):
        s = self._open_store()
        server.provision_default_accounts(s, production=False, rotate_from_env=False)
        local_sessions = server.SessionStore(store_ref=s)
        sess = local_sessions.issue(
            "operator", "Operator 01", account_id="op-01", password_version=1
        )
        self.assertIsNotNone(local_sessions.lookup(sess["token"]))

        with mock.patch.dict(os.environ, {"RESQNET_PASS_OP_01": "EnvRotatedOp!2026"}, clear=False):
            server.provision_default_accounts(
                s, production=False, rotate_from_env=True, active_sessions=local_sessions
            )

        self.assertFalse(s.account_password_matches("op-01", "InitialOpPass!2026"))
        self.assertTrue(s.account_password_matches("op-01", "EnvRotatedOp!2026"))
        acct = s.get_account("op-01")
        self.assertEqual(acct["password_version"], 2)
        self.assertEqual(acct["credential_source"], "env_rotated")
        self.assertIsNone(local_sessions.lookup(sess["token"]))

        # Audit event exists and contains no secrets
        events = s.events("SYSTEM")
        self.assertTrue(any(e["action"] == "password_rotated" for e in events))
        for e in events:
            self.assertNotIn("InitialOpPass!2026", e["reason"])
            self.assertNotIn("EnvRotatedOp!2026", e["reason"])

    def test_cli_rotation_invalidates_old_password_and_audit_is_secret_free(self):
        s = self._open_store()
        server.provision_default_accounts(s, production=False, rotate_from_env=False)
        s.close()

        env = dict(os.environ)
        env["NEW_OP_PW"] = "CliRotatedOp!2026"
        res = subprocess.run(
            [
                sys.executable,
                str(REPO_ROOT / "rotate_password.py"),
                "--db", self.db_path,
                "--account", "op-01",
                "--password-env", "NEW_OP_PW",
                "--actor", "ops-admin",
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr or res.stdout)
        self.assertNotIn("CliRotatedOp!2026", res.stdout + res.stderr)
        self.assertIn("password_version=2", res.stdout)

        s2 = self._open_store()
        self.assertIsNone(s2.authenticate_account("Operator 01", "InitialOpPass!2026"))
        auth = s2.authenticate_account("Operator 01", "CliRotatedOp!2026")
        self.assertIsNotNone(auth)
        self.assertEqual(auth["password_version"], 2)
        acct = s2.get_account("op-01")
        self.assertEqual(acct["credential_source"], "admin_rotated")

        events = s2.events("SYSTEM")
        rot = [e for e in events if e["action"] == "password_rotated"]
        self.assertEqual(len(rot), 1)
        self.assertEqual(rot[0]["actor"], "ops-admin")
        self.assertNotIn("CliRotatedOp!2026", rot[0]["reason"])
        self.assertNotIn("InitialOpPass!2026", rot[0]["reason"])

    def test_active_session_rejected_after_out_of_band_cli_rotation(self):
        s = self._open_store()
        server.provision_default_accounts(s, production=False, rotate_from_env=False)

        orig_store = server.store
        orig_sessions = server.sessions
        test_sessions = server.SessionStore(store_ref=s)
        try:
            server.store = s
            server.sessions = test_sessions
            sess = server.issue_session("operator", "Operator 01", account_id="op-01")
            self.assertEqual(sess["password_version"], 1)

            # Rotate password directly in DB (simulating external CLI process)
            s.rotate_account_password("op-01", "OutOfBandPass!2026", actor="admin-cli")

            handler = object.__new__(server.Handler)
            handler.headers = {"Authorization": f"Bearer {sess['token']}"}
            handler.client_address = ("127.0.0.1", 12345)
            with self.assertRaises(server.AuthError):
                handler._who(require_csrf=False)
            self.assertIsNone(test_sessions.lookup(sess["token"]))
        finally:
            server.store = orig_store
            server.sessions = orig_sessions

    def test_rotation_rejects_weak_same_disabled_and_missing_accounts(self):
        s = self._open_store()
        server.provision_default_accounts(s, production=False, rotate_from_env=False)

        # Weak password rejected
        with self.assertRaises(RuleError):
            s.rotate_account_password("op-01", "12345", actor="admin-cli")
        # Same password rejected
        with self.assertRaises(RuleError):
            s.rotate_account_password("op-01", "InitialOpPass!2026", actor="admin-cli")
        # Missing account rejected
        with self.assertRaises(NotFoundError):
            s.rotate_account_password("does-not-exist", "ValidNewPass!2026", actor="admin-cli")
        # Disabled account rejected
        with s.lock:
            with s._tx():
                s.db.execute("UPDATE accounts SET active=0 WHERE account_id=?", ("resp-sim-03",))
        with self.assertRaises(ForbiddenError):
            s.rotate_account_password("resp-sim-03", "ValidNewPass!2026", actor="admin-cli")

        # Original password and version untouched for op-01
        self.assertEqual(s.get_account("op-01")["password_version"], 1)
        self.assertTrue(s.account_password_matches("op-01", "InitialOpPass!2026"))

    def test_interrupted_rotation_rolls_back_atomically(self):
        s = self._open_store()
        server.provision_default_accounts(s, production=False, rotate_from_env=False)

        with mock.patch.object(s, "_event", side_effect=RuntimeError("simulated crash")):
            with self.assertRaises(RuntimeError):
                s.rotate_account_password("op-01", "ShouldRollback!2026", actor="admin-cli")

        # Account must remain at version 1 with old password intact
        self.assertEqual(s.get_account("op-01")["password_version"], 1)
        self.assertTrue(s.account_password_matches("op-01", "InitialOpPass!2026"))
        self.assertFalse(s.account_password_matches("op-01", "ShouldRollback!2026"))


if __name__ == "__main__":
    unittest.main()
