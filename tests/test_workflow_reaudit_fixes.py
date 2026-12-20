"""Regression tests for the three workflow integrity findings at commit 9c43b4a."""
import tempfile
import unittest
from pathlib import Path

from resqnet.core import RuleError, Store


class _Clock:
    def __init__(self, start=1000.0):
        self.t = start

    def __call__(self):
        return self.t


class WorkflowReauditFixesTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.clk = _Clock(1000.0)
        self.store = Store(str(Path(self.tmp.name) / "wf_reaudit.db"), clock=self.clk)
        self.store.provision_account("op-01", "operator", "Operator 01", "Op01PassStrong!2026")

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def _to_arrived(self, phone="+919800000101"):
        cid, _ = self.store.submit_report(12.9165, 80.1006, 8, phone, "road_crash")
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

    # ISSUE 1: Same-facility manual resend requires reason and MUST NOT reset ack timer
    def test_same_facility_resend_requires_reason_and_preserves_ack_timer(self):
        cid = self._to_arrived("+919800000101")
        t0 = self.clk.t
        self.store.act(cid, "operator", "Operator 01", "send_summary", facility="ED-A")

        self.clk.t += 120
        # Missing / whitespace reason rejected
        for bad in (None, "", "   "):
            with self.assertRaises(RuleError):
                self.store.act(cid, "operator", "Operator 01", "send_summary", facility="ED-A", reason=bad)

        # Valid same-facility resend records history but preserves original summary_sent timer
        self.store.act(cid, "operator", "Operator 01", "send_summary", facility="ED-A", reason="fax line busy; manual resend")
        c = self.store.get(cid)
        self.assertEqual(c["summary_sent"], t0)

        rows = self.store.db.execute(
            "SELECT facility, previous_facility, reassignment_reason, original_summary_sent, sent_at"
            " FROM facility_summaries WHERE case_id=? ORDER BY sent_at ASC",
            (cid,),
        ).fetchall()
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["sent_at"], t0)
        self.assertEqual(rows[1]["previous_facility"], "ED-A")
        self.assertEqual(rows[1]["reassignment_reason"], "fax line busy; manual resend")
        self.assertEqual(rows[1]["original_summary_sent"], t0)

        evs = [e for e in self.store.events(cid) if e["action"] == "send_summary"]
        self.assertIn("resent to ED-A: fax line busy; manual resend", evs[-1]["reason"])

        # Original ack timer STILL fires at t0 + 301s (181s after resend, NOT 301s after resend)
        self.clk.t += 181
        self.store.check_timeouts()
        flags = [e for e in self.store.events(cid) if e["action"] == "flag_ack_overdue"]
        self.assertEqual(len(flags), 1)

    # ISSUE 2: Operational notes rejected after ACKNOWLEDGED
    def test_operational_notes_rejected_after_acknowledged(self):
        cid = self._to_arrived("+919800000102")
        self.store.act(cid, "operator", "Operator 01", "send_summary", facility="ED-A")
        self.store.act(cid, "facility", "ED-A", "acknowledge")
        self.assertEqual(self.store.get(cid)["state"], "ACKNOWLEDGED")
        with self.assertRaises(RuleError):
            self.store.act(cid, "operator", "Operator 01", "note", reason="post-ack update")

    # ISSUE 3: UNREACHABLE resend requires prior escalation AND reason
    def test_unreachable_resend_requires_escalation_and_reason(self):
        cid, _ = self.store.submit_report(12.9165, 80.1006, 8, "+919800000103", "road_crash")
        self.store.act(cid, "operator", "Operator 01", "mark_unreachable", reason="no answer on 3 callbacks")
        self.assertEqual(self.store.get(cid)["state"], "UNREACHABLE")

        # Without escalation -> rejected
        with self.assertRaises(RuleError):
            self.store.act(cid, "operator", "Operator 01", "send_task", responder="SIM-07", reason="trying anyway")

        # Escalate with reason
        self.store.act(cid, "operator", "Operator 01", "escalate", reason="duty lead approved dispatch")

        # With escalation but missing reason -> rejected
        with self.assertRaises(RuleError):
            self.store.act(cid, "operator", "Operator 01", "send_task", responder="SIM-07")

        # With escalation AND reason -> accepted
        updated = self.store.act(
            cid, "operator", "Operator 01", "send_task",
            responder="SIM-07", reason="approved after escalation",
        )
        self.assertEqual(updated["state"], "COORDINATING")
        self.assertEqual(updated["responder"], "SIM-07")

        evs = [e["action"] for e in self.store.events(cid)]
        self.assertIn("mark_unreachable", evs)
        self.assertIn("escalate", evs)
        self.assertIn("send_task", evs)


if __name__ == "__main__":
    unittest.main()
