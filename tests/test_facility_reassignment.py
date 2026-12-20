"""Regression tests for facility summary reassignment and dual acknowledgement timers."""
import tempfile
import unittest
from pathlib import Path

from resqnet.core import ConflictError, ForbiddenError, RuleError, Store


class _Clock:
    def __init__(self, start=1000.0):
        self.t = start

    def __call__(self):
        return self.t


class FacilityReassignmentTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.tmp.name) / "fac_reassign.db")
        self.clk = _Clock(1000.0)
        self.store = Store(self.db_path, clock=self.clk)
        self.store.provision_account("op-01", "operator", "Operator 01", "Op01PassStrong!2026")

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def _to_arrived(self):
        cid, _ = self.store.submit_report(12.9165, 80.1006, 8, "+919800000071", "road_crash")
        self.store.act(cid, "operator", "Operator 01", "start_review", owner_account_id="op-01")
        self.store.act(cid, "operator", "Operator 01", "verify_callback")
        self.store.act(cid, "operator", "Operator 01", "confirm_location")
        self.store.act(cid, "operator", "Operator 01", "check_duplicates")
        self.store.act(cid, "operator", "Operator 01", "approve")
        self.store.act(cid, "operator", "Operator 01", "send_task", responder="SIM-07")
        self.store.act(cid, "responder", "SIM-07", "accept")
        self.store.act(cid, "responder", "SIM-07", "en_route")
        self.store.act(cid, "responder", "SIM-07", "arrived")
        return cid

    def test_reassignment_requires_reason_role_and_version(self):
        cid = self._to_arrived()
        self.store.act(cid, "operator", "Operator 01", "send_summary", facility="ED-A")

        # Missing / empty / whitespace-only reason rejected
        for bad in (None, "", "   "):
            with self.assertRaises(RuleError):
                self.store.act(cid, "operator", "Operator 01", "send_summary", facility="ED-B", reason=bad)

        # Facility and responder users cannot reassign summary
        with self.assertRaises(RuleError):
            self.store.act(cid, "facility", "ED-A", "send_summary", facility="ED-B", reason="redirect")
        with self.assertRaises(RuleError):
            self.store.act(cid, "responder", "SIM-07", "send_summary", facility="ED-B", reason="redirect")

        # Stale expected_version rejected
        cur_v = self.store.get(cid)["version"]
        with self.assertRaises(ConflictError):
            self.store.act(
                cid, "operator", "Operator 01", "send_summary",
                facility="ED-B", reason="capacity full", expected_version=cur_v - 1,
            )

        # Original assignment remains untouched
        self.assertEqual(self.store.get(cid)["facility"], "ED-A")

    def test_reassignment_preserves_original_timeline_and_dual_latencies(self):
        cid = self._to_arrived()
        t0 = self.clk.t

        # Initial summary to ED-A at t0
        self.store.act(cid, "operator", "Operator 01", "send_summary", facility="ED-A")
        first_sum = self.store.db.execute(
            "SELECT summary_id, facility, sent_at, original_summary_sent FROM facility_summaries WHERE case_id=?",
            (cid,),
        ).fetchone()
        self.assertEqual(first_sum["facility"], "ED-A")
        self.assertEqual(first_sum["original_summary_sent"], t0)

        # Reassign to ED-B 540 s later with explicit reason
        self.clk.t += 540
        self.store.act(cid, "operator", "Operator 01", "send_summary", facility="ED-B", reason="ED-A at capacity")

        rows = self.store.db.execute(
            "SELECT summary_id, facility, previous_facility, reassignment_reason,"
            " sent_at, original_summary_sent FROM facility_summaries WHERE case_id=? ORDER BY sent_at ASC",
            (cid,),
        ).fetchall()
        self.assertEqual(len(rows), 2)
        # First summary row preserved unchanged
        self.assertEqual(rows[0]["facility"], "ED-A")
        self.assertEqual(rows[0]["sent_at"], t0)
        # Second summary tracks previous facility, reason, and original delivery timestamp
        self.assertEqual(rows[1]["facility"], "ED-B")
        self.assertEqual(rows[1]["previous_facility"], "ED-A")
        self.assertEqual(rows[1]["reassignment_reason"], "ED-A at capacity")
        self.assertEqual(rows[1]["original_summary_sent"], t0)

        # Audit event records reassignment cleanly
        evs = [e for e in self.store.events(cid) if e["action"] == "send_summary"]
        self.assertIn("reassigned ED-A -> ED-B: ED-A at capacity", evs[-1]["reason"])

        # Wrong facility acknowledging ED-B's summary ID is rejected
        with self.assertRaises(ForbiddenError):
            self.store.act(cid, "facility", "ED-A", "acknowledge", summary_id=rows[1]["summary_id"])

        # ED-B acknowledges 60 s after reassignment (600 s after original ED-A delivery)
        self.clk.t += 60
        self.store.act(cid, "facility", "ED-B", "acknowledge", summary_id=rows[1]["summary_id"])

        # Duplicate acknowledgement rejected
        with self.assertRaises(RuleError):
            self.store.act(cid, "facility", "ED-B", "acknowledge", summary_id=rows[1]["summary_id"])

        # Separate metrics preserve both definitions without mixing them
        m = self.store.metrics()
        self.assertEqual(m["avg_ack_latency_s"], 60.0)
        self.assertEqual(m["avg_orig_ack_latency_s"], 600.0)

        # Reopen persistent DB and confirm both rows & latencies persist
        reopened = Store(self.db_path)
        try:
            rm = reopened.metrics()
            self.assertEqual(rm["avg_ack_latency_s"], 60.0)
            self.assertEqual(rm["avg_orig_ack_latency_s"], 600.0)
        finally:
            reopened.close()


if __name__ == "__main__":
    unittest.main()
