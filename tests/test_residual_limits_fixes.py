"""Regression tests for CodeRabbit findings and remaining residual limit fixes."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import server
from resqnet.core import (
    MAX_SESSIONS_PER_ACCOUNT,
    RuleError,
    SessionCapacityError,
    Store,
    redact_sensitive,
)


class ResidualLimitsFixesTests(unittest.TestCase):
    def test_ordinary_vehicle_description_not_over_redacted(self):
        self.assertEqual(redact_sensitive("vehicle on fire"), "vehicle on fire")
        self.assertEqual(redact_sensitive("vehicle crashed near signal"), "vehicle crashed near signal")
        # Actual plates and labeled registration values are still redacted
        self.assertIn("[redacted-vehicle]", redact_sensitive("vehicle no: TN 09 AB 1234"))
        self.assertIn("[redacted-vehicle]", redact_sensitive("plate: KA01MX9999"))
        self.assertIn("[redacted-vehicle]", redact_sensitive("MH-12-DE-1433"))

    def test_unpunctuated_patient_name_redacted_without_hiding_status(self):
        out1 = redact_sensitive("Patient Rahul Sharma near gate")
        self.assertNotIn("Rahul Sharma", out1)
        self.assertIn("[redacted-name]", out1)
        self.assertIn("near gate", out1)

        out2 = redact_sensitive("Victim Ananya Iyer reported crash")
        self.assertNotIn("Ananya Iyer", out2)
        self.assertIn("[redacted-name]", out2)

        # Pure status phrases without a name stay readable
        self.assertIn("stable", redact_sensitive("patient stable and alert"))

    def test_callback_encrypted_at_rest_with_blind_index_rate_limit(self):
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "enc.db")
            s = Store(db, data_key="synthetic-test-master-key-2026")
            try:
                cid, _ = s.submit_report(12.9165, 80.1006, 10, "+919800000099", "road_crash")
                raw_row = s.db.execute("SELECT callback, callback_hmac FROM cases WHERE id=?", (cid,)).fetchone()
                self.assertTrue(raw_row["callback"].startswith("v2:aes256gcm:"))
                self.assertNotIn("9800000099", raw_row["callback"])
                self.assertTrue(raw_row["callback_hmac"].startswith("k1:"))
                self.assertEqual(len(raw_row["callback_hmac"].split(":", 1)[1]), 64)

                # Authorized operator read decrypts cleanly
                self.assertEqual(s.get(cid)["callback"], "+919800000099")
                self.assertNotIn("callback_hmac", s.get(cid))

                # Rate limit of 3 reports / 10 min still works via blind index
                s.submit_report(12.9165, 80.1006, 10, "+919800000099", "road_crash")
                s.submit_report(12.9165, 80.1006, 10, "+919800000099", "road_crash")
                with self.assertRaises(RuleError):
                    s.submit_report(12.9165, 80.1006, 10, "+919800000099", "road_crash")

                # Reopening with same key decrypts cleanly
                s.close()
                s2 = Store(db, data_key="synthetic-test-master-key-2026")
                try:
                    self.assertEqual(s2.get(cid)["callback"], "+919800000099")
                finally:
                    s2.close()
                # Re-assign empty open store so outer finally closes safely
                s = Store(":memory:")
            finally:
                s.close()

    def test_per_account_session_cap_protects_other_accounts(self):
        with tempfile.TemporaryDirectory() as td:
            s = Store(str(Path(td) / "sess_cap.db"))
            try:
                for _ in range(MAX_SESSIONS_PER_ACCOUNT):
                    s.create_session("op-01", "operator", "Operator 01")
                with self.assertRaises(SessionCapacityError):
                    s.create_session("op-01", "operator", "Operator 01")
                # Another legitimate account can still sign in
                op2 = s.create_session("op-02", "operator", "Operator 02")
                self.assertIsNotNone(s.lookup_session(op2["token"]))
            finally:
                s.close()

    def test_export_chunk_query_bounded_with_limit(self):
        with tempfile.TemporaryDirectory() as td:
            s = Store(str(Path(td) / "exp_lim.db"))
            try:
                for i in range(5):
                    cid, _ = s.submit_report(12.9, 80.1, 10, f"+91980006{i:04d}", "road_crash")
                    s.act(cid, "operator", "Operator 01", "start_review")
                out = json.loads(s.export(limit=2))
                self.assertEqual(len(out["cases"]), 2)
                cids = {c["id"] for c in out["cases"]}
                self.assertTrue(all(e["case_id"] in cids for e in out["events"]))
                self.assertEqual(out["metadata"]["case_count"], 2)
                self.assertEqual(out["metadata"]["event_count"], len(out["events"]))
            finally:
                s.close()


if __name__ == "__main__":
    unittest.main()
