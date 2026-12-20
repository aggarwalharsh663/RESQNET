import unittest

from resqnet.core import Store, RuleError


class Clock:
    def __init__(self):
        self.t = 1_000_000.0

    def __call__(self):
        return self.t


def ready(s, cid, responder="SIM-07"):
    for a in ("start_review", "verify_callback", "confirm_location", "check_duplicates", "approve"):
        s.act(cid, "operator", "op", a)
    s.act(cid, "operator", "op", "send_task", responder=responder)


class CoreTests(unittest.TestCase):
    def setUp(self):
        self.clk = Clock()
        self.s = Store(clock=self.clk)
        self.addCleanup(self.s.close)
        self.cid, self.tok = self.s.submit_report(12.9165, 80.1006, 8, "+919800000021", "road_crash")

    def test_happy_path_reaches_acknowledged(self):
        s, c = self.s, self.cid
        ready(s, c)
        s.act(c, "responder", "SIM-07", "accept")
        s.act(c, "responder", "SIM-07", "en_route")
        s.act(c, "responder", "SIM-07", "arrived")
        s.act(c, "operator", "op", "send_summary", facility="ED")
        s.act(c, "facility", "ED", "acknowledge")
        self.assertEqual(s.get(c)["state"], "ACKNOWLEDGED")
        s.act(c, "operator", "op", "close", reason="hospital acknowledged receipt")
        self.assertEqual(s.get(c)["state"], "CLOSED")

    def test_required_fields_validated(self):
        with self.assertRaises(RuleError):
            self.s.submit_report(None, None, 0, "12345", "road_crash")
        with self.assertRaises(RuleError):
            self.s.submit_report(12.9, 80.1, 5, "+919800000021", "unknown")

    def test_cannot_approve_without_checks(self):
        self.s.act(self.cid, "operator", "op", "start_review")
        with self.assertRaises(RuleError):
            self.s.act(self.cid, "operator", "op", "approve")

    def test_roles_cannot_skip_steps(self):
        with self.assertRaises(RuleError):
            self.s.act(self.cid, "responder", "SIM-07", "accept")   # no task sent
        with self.assertRaises(RuleError):
            self.s.act(self.cid, "facility", "ED", "acknowledge")   # no summary
        with self.assertRaises(RuleError):
            self.s.act(self.cid, "witness", "w", "approve")

    def test_other_responder_cannot_act(self):
        ready(self.s, self.cid)
        with self.assertRaises(RuleError):
            self.s.act(self.cid, "responder", "SIM-03", "accept")

    def test_no_acceptance_stalls_back_to_operator(self):
        ready(self.s, self.cid)
        self.clk.t += 181
        self.s.check_timeouts()
        c = self.s.get(self.cid)
        self.assertEqual(c["state"], "STALLED")
        self.assertEqual(c["owner"], "op")
        # operator must escalate with a reason before re-sending from STALLED; nothing closed silently
        self.s.act(self.cid, "operator", "op", "escalate", reason="no acceptance; approved fallback notified")
        self.s.act(self.cid, "operator", "op", "send_task", responder="SIM-03", reason="reassigned to SIM-03")
        self.assertEqual(self.s.get(self.cid)["state"], "COORDINATING")
        self.assertEqual(self.s.metrics()["silently_closed_cases"], 0)

    def test_decline_needs_reason_and_returns_to_operator(self):
        ready(self.s, self.cid)
        with self.assertRaises(RuleError):
            self.s.act(self.cid, "responder", "SIM-07", "decline")
        self.s.act(self.cid, "responder", "SIM-07", "decline", reason="vehicle breakdown")
        c = self.s.get(self.cid)
        self.assertEqual((c["state"], c["owner"]), ("DECLINED", "op"))

    def test_facility_ack_overdue_is_flagged_not_closed(self):
        s, c = self.s, self.cid
        ready(s, c)
        for a in ("accept", "en_route", "arrived"):
            s.act(c, "responder", "SIM-07", a)
        s.act(c, "operator", "op", "send_summary", facility="ED")
        self.clk.t += 301
        s.check_timeouts()
        self.assertEqual(s.get(c)["state"], "ARRIVED")
        self.assertTrue(any(e["action"] == "flag_ack_overdue" for e in s.events(c)))

    def test_duplicate_detected_and_merged_by_human(self):
        d, _ = self.s.submit_report(12.9168, 80.1009, 20, "+919800000034", "road_crash")
        self.assertIn(self.cid, self.s.possible_duplicates(d))
        self.s.act(d, "operator", "op", "merge_into", reason="same crash", target=self.cid)
        self.assertEqual(self.s.get(d)["state"], "CANCELLED")

    def test_rate_limit(self):
        for _ in range(2):
            self.s.submit_report(13.0, 80.2, 5, "+919800000021", "road_crash")
        with self.assertRaises(RuleError):
            self.s.submit_report(13.0, 80.2, 5, "+919800000021", "road_crash")

    def test_facility_view_hides_callback(self):
        ready(self.s, self.cid)
        for a in ("accept", "en_route"):
            self.s.act(self.cid, "responder", "SIM-07", a)
        self.s.act(self.cid, "operator", "op", "send_summary", facility="ED")
        view = self.s.facility_view("ED")
        self.assertNotIn("callback", view[0])

    def test_witness_token_required(self):
        with self.assertRaises(RuleError):
            self.s.witness_view(self.cid, "wrong")
        self.assertEqual(self.s.witness_view(self.cid, self.tok)["state"], "RECEIVED")

    def test_every_event_attributed(self):
        ready(self.s, self.cid)
        for e in self.s.events():
            self.assertTrue(e["role"] and e["actor"] and e["ts"])


if __name__ == "__main__":
    unittest.main()
