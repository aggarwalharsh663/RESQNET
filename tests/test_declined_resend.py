"""Regression tests for Prompt 9: DECLINED task resend requires escalation + reason."""
import threading
import unittest

from resqnet.core import Store, RuleError, ConflictError


class FakeClock:
    def __init__(self, start=1_000_000.0):
        self.t = start

    def __call__(self):
        return self.t


def _send_and_decline(s, cid):
    for a in ("start_review", "verify_callback", "confirm_location", "check_duplicates", "approve"):
        s.act(cid, "operator", "Operator 02", a)
    s.act(cid, "operator", "Operator 02", "send_task", responder="SIM-07")
    s.act(cid, "responder", "SIM-07", "decline", reason="vehicle breakdown")


class DeclinedResendTests(unittest.TestCase):
    def setUp(self):
        self.clk = FakeClock()
        self.s = Store(clock=self.clk)
        self.addCleanup(self.s.close)

    def test_declined_resend_without_escalation_rejected(self):
        cid, _ = self.s.submit_report(12.9, 80.1, 8, "+919800000071", "road_crash")
        _send_and_decline(self.s, cid)
        with self.assertRaises(RuleError):
            self.s.act(cid, "operator", "Operator 02", "send_task", responder="SIM-03", reason="try again")
        self.assertEqual(self.s.get(cid)["state"], "DECLINED")

    def test_declined_resend_without_reason_rejected(self):
        cid, _ = self.s.submit_report(12.9, 80.1, 8, "+919800000072", "road_crash")
        _send_and_decline(self.s, cid)
        self.s.act(cid, "operator", "Operator 02", "escalate", reason="fallback notified")
        with self.assertRaises(RuleError):
            self.s.act(cid, "operator", "Operator 02", "send_task", responder="SIM-03")
        self.assertEqual(self.s.get(cid)["state"], "DECLINED")

    def test_declined_resend_by_unauthorized_user_rejected(self):
        cid, _ = self.s.submit_report(12.9, 80.1, 8, "+919800000073", "road_crash")
        _send_and_decline(self.s, cid)
        self.s.act(cid, "operator", "Operator 02", "escalate", reason="fallback notified")
        with self.assertRaises(RuleError):
            self.s.act(cid, "responder", "SIM-07", "send_task", responder="SIM-03", reason="handoff")
        with self.assertRaises(RuleError):
            self.s.act(cid, "facility", "City Hospital ED (simulated)", "send_task", responder="SIM-03", reason="handoff")

    def test_declined_resend_with_escalation_and_reason_preserves_history(self):
        cid, _ = self.s.submit_report(12.9, 80.1, 8, "+919800000074", "road_crash")
        _send_and_decline(self.s, cid)
        self.clk.t += 30
        self.s.act(cid, "operator", "Operator 02", "escalate", reason="duty lead approved fallback")
        self.clk.t += 10
        self.s.act(cid, "operator", "Operator 02", "send_task", responder="SIM-03", reason="assigned fallback unit")

        c = self.s.get(cid)
        self.assertEqual(c["state"], "COORDINATING")
        self.assertEqual(c["responder"], "SIM-03")
        evs = self.s.events(cid)
        actions = [e["action"] for e in evs]
        self.assertIn("decline", actions)
        self.assertIn("escalate", actions)
        self.assertEqual(actions[-1], "send_task")
        self.assertIn("SIM-07 -> SIM-03", evs[-1]["reason"])

    def test_concurrent_declined_resends_serialized_by_version(self):
        cid, _ = self.s.submit_report(12.9, 80.1, 8, "+919800000075", "road_crash")
        _send_and_decline(self.s, cid)
        self.s.act(cid, "operator", "Operator 02", "escalate", reason="fallback approved")
        ver = self.s.get(cid)["version"]
        results = []
        barrier = threading.Barrier(2)

        def resend():
            barrier.wait()
            try:
                self.s.act(cid, "operator", "Operator 02", "send_task", responder="SIM-03", reason="reassigned", expected_version=ver)
                results.append("ok")
            except ConflictError:
                results.append("conflict")

        t1 = threading.Thread(target=resend)
        t2 = threading.Thread(target=resend)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        self.assertEqual(sorted(results), ["conflict", "ok"])


if __name__ == "__main__":
    unittest.main()
