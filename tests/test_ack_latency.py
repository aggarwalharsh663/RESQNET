"""Regression tests for Prompt 10: accurate acknowledgement latency across multiple summaries."""
import unittest

from resqnet.core import Store, RuleError, ForbiddenError


class FakeClock:
    def __init__(self, start=1_000_000.0):
        self.t = start

    def __call__(self):
        return self.t


def _to_arrived(s, cid):
    for a in ("start_review", "verify_callback", "confirm_location", "check_duplicates", "approve"):
        s.act(cid, "operator", "Operator 02", a)
    s.act(cid, "operator", "Operator 02", "send_task", responder="SIM-07")
    for a in ("accept", "en_route", "arrived"):
        s.act(cid, "responder", "SIM-07", a)


class AckLatencyTests(unittest.TestCase):
    def setUp(self):
        self.clk = FakeClock()
        self.s = Store(clock=self.clk)
        self.addCleanup(self.s.close)

    def test_second_summary_ack_after_60s_is_60s_not_600s(self):
        cid, _ = self.s.submit_report(12.9, 80.1, 8, "+919800000091", "road_crash")
        _to_arrived(self.s, cid)

        # First summary sent at t = 0
        self.s.act(cid, "operator", "Operator 02", "send_summary", facility="ED-A")
        # 540 s (9 min) later, second summary sent to ED-B
        self.clk.t += 540
        self.s.act(cid, "operator", "Operator 02", "send_summary", facility="ED-B", reason="ED-A at capacity")
        # 60 s after second summary (600 s after first!), ED-B acknowledges
        self.clk.t += 60
        self.s.act(cid, "facility", "ED-B", "acknowledge")

        m = self.s.metrics()
        self.assertEqual(m["avg_ack_latency_s"], 60.0)

        rows = self.s.db.execute(
            "SELECT facility, acknowledged_at, ack_latency_s FROM facility_summaries ORDER BY sent_at"
        ).fetchall()
        self.assertEqual(len(rows), 2)
        self.assertIsNone(rows[0]["acknowledged_at"])
        self.assertIsNone(rows[0]["ack_latency_s"])
        self.assertEqual(rows[1]["facility"], "ED-B")
        self.assertEqual(rows[1]["ack_latency_s"], 60.0)

    def test_first_summary_acknowledged_after_120s(self):
        cid, _ = self.s.submit_report(12.9, 80.1, 8, "+919800000092", "road_crash")
        _to_arrived(self.s, cid)
        self.s.act(cid, "operator", "Operator 02", "send_summary", facility="ED-A")
        self.clk.t += 120
        self.s.act(cid, "facility", "ED-A", "acknowledge")
        self.assertEqual(self.s.metrics()["avg_ack_latency_s"], 120.0)

    def test_explicit_summary_id_and_wrong_summary_rejected(self):
        cid1, _ = self.s.submit_report(12.9, 80.1, 8, "+919800000093", "road_crash")
        cid2, _ = self.s.submit_report(12.95, 80.15, 8, "+919800000094", "road_crash")
        _to_arrived(self.s, cid1)
        _to_arrived(self.s, cid2)
        self.s.act(cid1, "operator", "Operator 02", "send_summary", facility="ED-A")
        self.s.act(cid2, "operator", "Operator 02", "send_summary", facility="ED-B")
        sum1 = self.s.db.execute("SELECT summary_id FROM facility_summaries WHERE case_id=?", (cid1,)).fetchone()[0]
        sum2 = self.s.db.execute("SELECT summary_id FROM facility_summaries WHERE case_id=?", (cid2,)).fetchone()[0]

        # Wrong facility / wrong case summary_id rejected
        with self.assertRaises(ForbiddenError):
            self.s.act(cid1, "facility", "ED-A", "acknowledge", summary_id=sum2)

        # Valid explicit summary_id succeeds
        self.clk.t += 45
        self.s.act(cid1, "facility", "ED-A", "acknowledge", summary_id=sum1)
        self.assertEqual(self.s.metrics()["avg_ack_latency_s"], 45.0)

    def test_zero_second_latency_distinct_from_missing_ack(self):
        cid1, _ = self.s.submit_report(12.9, 80.1, 8, "+919800000095", "road_crash")
        _to_arrived(self.s, cid1)
        self.s.act(cid1, "operator", "Operator 02", "send_summary", facility="ED-A")
        self.assertIsNone(self.s.metrics()["avg_ack_latency_s"])
        # Acknowledge at same clock tick -> 0.0 s (NOT None!)
        self.s.act(cid1, "facility", "ED-A", "acknowledge")
        self.assertEqual(self.s.metrics()["avg_ack_latency_s"], 0.0)


if __name__ == "__main__":
    unittest.main()
