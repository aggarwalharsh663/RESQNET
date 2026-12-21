"""Regression tests for safe SQLite legacy-plaintext migration, WAL checkpoint, and VACUUM cleanup."""
import base64
import json
import os
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from resqnet.core import RuleError, Store

REPO_ROOT = Path(__file__).resolve().parent.parent


class SqliteCleanupTests(unittest.TestCase):
    def test_sanitize_storage_refuses_unmigrated_rows_and_compacts_after_migration(self):
        secret_phone = "+919844445555"
        key = "base64:" + base64.b64encode(secrets.token_bytes(32)).decode("ascii")

        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "cleanup.db"
            # Seed a legacy DB with plaintext callback and expired idempotency row
            con = sqlite3.connect(str(db))
            con.executescript(
                """
                CREATE TABLE cases (
                  id TEXT PRIMARY KEY, created REAL, state TEXT, owner TEXT,
                  lat REAL, lon REAL, accuracy_m REAL, landmark TEXT, callback TEXT,
                  incident_type TEXT, context TEXT, media_consent INTEGER, witness_token TEXT,
                  callback_verified INTEGER DEFAULT 0, location_confirmed INTEGER DEFAULT 0,
                  duplicates_checked INTEGER DEFAULT 0, responder TEXT, facility TEXT,
                  task_sent REAL, summary_sent REAL, last_update REAL, merged_into TEXT,
                  escalated INTEGER DEFAULT 0
                );
                """
            )
            con.execute(
                "INSERT INTO cases(id,created,state,owner,lat,lon,accuracy_m,landmark,callback,"
                "incident_type,context,media_consent,witness_token,last_update)"
                " VALUES('RQ-1042',1000,'RECEIVED','unassigned',12.9,80.1,10,'L1',?,'road_crash','',0,'sha256:a',1000)",
                (secret_phone,),
            )
            con.commit()
            con.close()

            # Without key: sanitize_storage refuses because plaintext row remains unmigrated
            s_nokey = Store(str(db))
            try:
                with self.assertRaises(RuleError):
                    s_nokey.sanitize_storage()
            finally:
                s_nokey.close()

            # With key: migrates row to v2 AES-256-GCM, checkpoints WAL, and VACUUMs file
            s_key = Store(str(db), data_keys={"k1": key}, active_key_id="k1")
            try:
                res = s_key.sanitize_storage()
                self.assertEqual(res["unmigrated_callbacks"], 0)
                self.assertEqual(res["vacuum"], "ok")
                self.assertEqual(s_key.get("RQ-1042")["callback"], secret_phone)
            finally:
                s_key.close()

            # Raw SQLite file bytes should no longer contain the migrated plaintext phone number
            raw_bytes = db.read_bytes()
            self.assertNotIn(secret_phone.encode("ascii"), raw_bytes)

            # Re-running via sanitize_db.py CLI succeeds cleanly
            env = dict(os.environ)
            env["RESQNET_DATA_KEYS"] = json.dumps({"k1": key})
            proc = subprocess.run(
                [sys.executable, str(REPO_ROOT / "sanitize_db.py"), "--db", str(db)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr or proc.stdout)
            self.assertIn("unmigrated_callbacks=0", proc.stdout)

    def test_sanitize_storage_prunes_expired_idempotency_and_preserves_live_data(self):
        key = "base64:" + base64.b64encode(secrets.token_bytes(32)).decode("ascii")
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "idem_clean.db")
            s = Store(db, data_keys={"k1": key}, active_key_id="k1")
            try:
                cid, _ = s.submit_report(12.9, 80.1, 10, "+919855556666", "road_crash")
                with s.lock:
                    with s._tx():
                        s.db.execute(
                            "INSERT INTO idempotency_keys(scope,owner_id,idem_key,fingerprint,status,"
                            "response_code,response_json,created_at,expires_at)"
                            " VALUES('submit_report','anon:1','exp-k','fp','completed',201,'{}',1,2)"
                        )
                s.sanitize_storage()
                cnt = s.db.execute("SELECT COUNT(*) FROM idempotency_keys WHERE idem_key='exp-k'").fetchone()[0]
                self.assertEqual(cnt, 0)
                self.assertEqual(s.get(cid)["callback"], "+919855556666")
            finally:
                s.close()


if __name__ == "__main__":
    unittest.main()
