"""Regression tests for Prompt 4: pre-review checks, TOCTOU duplicate gate, and reassignment audit."""
import threading
import unittest

from resqnet.core import Store, RuleError, ConflictError


class FakeClock:
    def __init__(self, start=1_000_000.0):
        self.t = start

    def __call__(self):
        return self.t


def _to_coordinating(s, cid):
    for a in ("start_review", "verify_callback", "confirm_location", "check_duplicates", "approve"):
        s.act(cid, "operator", "op", a)


class WorkflowIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.clk = FakeClock()
        self.s = Store(clock=self.clk)
        self.addCleanup(self.s.close)

    def test_checks_before_start_review_rejected(self):
        cid, _ = self.s.submit_report(12.9, 80.1, 8, "+919800000041", "road_crash")
        for action in ("verify_callback", "confirm_location", "check_duplicates"):
            with self.assertRaises(RuleError):
                self.s.act(cid, "operator", "op", action)
        # After start_review, all 3 checks succeed
        self.s.act(cid, "operator", "op", "start_review")
        for action in ("verify_callback", "confirm_location", "check_duplicates"):
            self.s.act(cid, "operator", "op", action)
        self.s.act(cid, "operator", "op", "approve")
        self.assertEqual(self.s.get(cid)["state"], "COORDINATING")

    def test_checks_after_approval_rejected(self):
        cid, _ = self.s.submit_report(12.9, 80.1, 8, "+919800000042", "road_crash")
        _to_coordinating(self.s, cid)
        for action in ("verify_callback", "confirm_location", "check_duplicates"):
            with self.assertRaises(RuleError):
                self.s.act(cid, "operator", "op", action)

    def test_duplicate_arriving_after_check_blocks_approve(self):
        cid, _ = self.s.submit_report(12.9165, 80.1006, 8, "+919800000043", "road_crash")
        self.s.act(cid, "operator", "op", "start_review")
        self.s.act(cid, "operator", "op", "verify_callback")
        self.s.act(cid, "operator", "op", "confirm_location")
        self.s.act(cid, "operator", "op", "check_duplicates")

        # Duplicate report arrives AFTER check_duplicates but BEFORE approve (TOCTOU!)
        self.clk.t += 30
        dup_id, _ = self.s.submit_report(12.9167, 80.1008, 8, "+919800000044", "road_crash")

        # Approve MUST be blocked with ConflictError
        with self.assertRaises(ConflictError) as ctx:
            self.s.act(cid, "operator", "op", "approve")
        self.assertIn(dup_id, str(ctx.exception))

        # After re-running check_duplicates to acknowledge the new candidate, approve succeeds
        self.s.act(cid, "operator", "op", "check_duplicates")
        self.s.act(cid, "operator", "op", "approve")
        self.assertEqual(self.s.get(cid)["state"], "COORDINATING")

    def test_concurrent_duplicate_and_approve_is_serialized(self):
        cid, _ = self.s.submit_report(12.9165, 80.1006, 8, "+919800000045", "road_crash")
        self.s.act(cid, "operator", "op", "start_review")
        self.s.act(cid, "operator", "op", "verify_callback")
        self.s.act(cid, "operator", "op", "confirm_location")
        self.s.act(cid, "operator", "op", "check_duplicates")

        outcomes = {}
        barrier = threading.Barrier(2)

        def create_dup():
            barrier.wait()
            dup_id, _ = self.s.submit_report(12.9166, 80.1007, 8, "+919800000046", "road_crash")
            outcomes["dup"] = dup_id

        def try_approve():
            barrier.wait()
            try:
                self.s.act(cid, "operator", "op", "approve")
                outcomes["approve"] = "ok"
            except ConflictError:
                outcomes["approve"] = "conflict"

        t1 = threading.Thread(target=create_dup)
        t2 = threading.Thread(target=try_approve)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        self.assertIn(outcomes["approve"], ("ok", "conflict"))
        self.assertEqual(self.s.get(cid)["state"], "COORDINATING" if outcomes["approve"] == "ok" else "UNDER_REVIEW")

    def test_reassignment_requires_reason_and_logs_previous_and_new_assignee(self):
        cid, _ = self.s.submit_report(12.9, 80.1, 8, "+919800000047", "road_crash")
        _to_coordinating(self.s, cid)
        # First assignment succeeds without reason
        self.s.act(cid, "operator", "op", "send_task", responder="SIM-07")
        t_first = self.s.get(cid)["task_sent"]

        # Reassignment without reason MUST be rejected and NOT reset task_sent!
        self.clk.t += 60
        with self.assertRaises(RuleError):
            self.s.act(cid, "operator", "op", "send_task", responder="SIM-03")
        self.assertEqual(self.s.get(cid)["task_sent"], t_first)
        self.assertEqual(self.s.get(cid)["responder"], "SIM-07")

        # Reassignment by unauthorized role rejected
        with self.assertRaises(RuleError):
            self.s.act(cid, "responder", "SIM-07", "send_task", responder="SIM-03", reason="busy")

        # Reassignment with valid reason succeeds, resets timer explicitly, and records prev -> new
        self.s.act(cid, "operator", "op", "send_task", responder="SIM-03", reason="closer unit available")
        c = self.s.get(cid)
        self.assertEqual(c["responder"], "SIM-03")
        self.assertEqual(c["task_sent"], self.clk.t)
        ev = self.s.events(cid)[-1]
        self.assertIn("SIM-07 -> SIM-03", ev["reason"])
        self.assertIn("closer unit available", ev["reason"])

        # Repeated reassignment after overdue STALLED requires escalation AND reason
        self.clk.t += 181
        self.s.check_timeouts()
        self.assertEqual(self.s.get(cid)["state"], "STALLED")
        with self.assertRaises(RuleError):
            self.s.act(cid, "operator", "op", "send_task", responder="SIM-07", reason="skip esc")
        self.s.act(cid, "operator", "op", "escalate", reason="duty lead notified")
        self.s.act(cid, "operator", "op", "send_task", responder="SIM-07", reason="reassigned post-escalation")
        self.assertEqual(self.s.get(cid)["state"], "COORDINATING")
        self.assertEqual(self.s.get(cid)["responder"], "SIM-07")


if __name__ == "__main__":
    unittest.main()
