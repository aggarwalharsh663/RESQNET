"""Regression tests for Prompt 12: legacy database ID migration & collision-free ID generation."""
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest

from resqnet.core import Store


LEGACY_SCHEMA = """
CREATE TABLE cases (
  id TEXT PRIMARY KEY, created REAL, state TEXT, owner TEXT,
  lat REAL, lon REAL, accuracy_m REAL, landmark TEXT, callback TEXT, incident_type TEXT,
  context TEXT, media_consent INTEGER, witness_token TEXT,
  callback_verified INTEGER DEFAULT 0, location_confirmed INTEGER DEFAULT 0,
  duplicates_checked INTEGER DEFAULT 0, responder TEXT, facility TEXT,
  task_sent REAL, summary_sent REAL, last_update REAL, merged_into TEXT, escalated INTEGER DEFAULT 0
);
CREATE TABLE events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, case_id TEXT, ts REAL, role TEXT, actor TEXT,
  action TEXT, from_state TEXT, to_state TEXT, reason TEXT
);
"""


class LegacyIdMigrationTests(unittest.TestCase):
    def test_legacy_db_with_rq1042_no_collision_and_data_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "legacy_single.db"
            conn = sqlite3.connect(str(db_path))
            conn.executescript(LEGACY_SCHEMA)
            conn.execute(
                "INSERT INTO cases(id,created,state,owner,lat,lon,accuracy_m,landmark,callback,incident_type,"
                "context,media_consent,witness_token,last_update)"
                " VALUES('RQ-1042',1000.0,'RECEIVED','operator',12.9,80.1,8,'Old Pin','+919800000001','road_crash','old ctx',0,'oldtok',1000.0)"
            )
            conn.execute(
                "INSERT INTO events(case_id,ts,role,actor,action,from_state,to_state,reason)"
                " VALUES('RQ-1042',1000.0,'witness','witness-app','submit','','RECEIVED','')"
            )
            conn.commit()
            conn.close()

            s = Store(str(db_path))
            try:
                new_id, _ = s.submit_report(12.95, 80.15, 8, "+919800000002", "road_crash")
                self.assertEqual(new_id, "RQ-1043")
                # Legacy record and audit event remain intact
                old = s.get("RQ-1042")
                self.assertEqual(old["landmark"], "Old Pin")
                self.assertEqual(len(s.events("RQ-1042")), 1)
            finally:
                s.close()

    def test_legacy_db_with_multiple_ids_and_deleted_historical_event_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "legacy_multi.db"
            conn = sqlite3.connect(str(db_path))
            conn.executescript(LEGACY_SCHEMA)
            conn.execute(
                "INSERT INTO cases(id,created,state,owner,lat,lon,accuracy_m,landmark,callback,incident_type,"
                "context,media_consent,witness_token,last_update)"
                " VALUES('RQ-1042',1000.0,'RECEIVED','operator',12.9,80.1,8,'Pin A','+919800000001','road_crash','',0,'t1',1000.0)"
            )
            # RQ-1045 existed in history (events) but was deleted from cases
            conn.execute(
                "INSERT INTO events(case_id,ts,role,actor,action,from_state,to_state,reason)"
                " VALUES('RQ-1045',1010.0,'witness','witness-app','submit','','RECEIVED','')"
            )
            conn.commit()
            conn.close()

            s = Store(str(db_path))
            try:
                new_id, _ = s.submit_report(12.95, 80.15, 8, "+919800000003", "road_crash")
                self.assertEqual(new_id, "RQ-1046")
            finally:
                s.close()

    def test_forced_counter_lag_collision_retry_succeeds(self):
        s = Store()
        self.addCleanup(s.close)
        c1, _ = s.submit_report(12.9, 80.1, 8, "+919800000011", "road_crash")
        self.assertEqual(c1, "RQ-1042")
        # Force counter backwards to simulate corrupted/stale counter
        s.db.execute("UPDATE counters SET val=1041 WHERE name='case_id'")
        c2, _ = s.submit_report(12.9, 80.1, 8, "+919800000012", "road_crash")
        self.assertEqual(c2, "RQ-1043")

    def test_concurrent_report_creation_produces_unique_ids(self):
        s = Store()
        self.addCleanup(s.close)
        ids = []
        lock = threading.Lock()
        barrier = threading.Barrier(8)

        def create(i):
            barrier.wait()
            cid, _ = s.submit_report(12.9 + i * 0.01, 80.1, 8, f"+91980002{i:04d}", "road_crash")
            with lock:
                ids.append(cid)

        threads = [threading.Thread(target=create, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(len(ids), 8)
        self.assertEqual(len(set(ids)), 8)

    def test_restart_continues_monotonic_ids(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "restart.db"
            s1 = Store(str(db_path))
            c1, _ = s1.submit_report(12.9, 80.1, 8, "+919800000021", "road_crash")
            s1.close()

            s2 = Store(str(db_path))
            try:
                c2, _ = s2.submit_report(12.9, 80.1, 8, "+919800000022", "road_crash")
                self.assertEqual((c1, c2), ("RQ-1042", "RQ-1043"))
            finally:
                s2.close()


if __name__ == "__main__":
    unittest.main()
