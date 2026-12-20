"""Positive and negative tests for closure reasons and centralized state-based action policy."""
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from resqnet.core import ConflictError, MAX_REASON_LEN, RuleError, Store


class ClosureAndStatePolicyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(str(Path(self.tmp.name) / "policy.db"))
        self.store.provision_account("op-01", "operator", "Operator 01", "Op01PassStrong!2026")

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def _new_case(self, phone="+919800000051"):
        cid, _ = self.store.submit_report(12.9165, 80.1006, 10, phone, "road_crash")
        return cid

    def _advance_to_acknowledged(self, cid):
        self.store.act(cid, "operator", "Operator 01", "start_review", owner_account_id="op-01")
        self.store.act(cid, "operator", "Operator 01", "verify_callback")
        self.store.act(cid, "operator", "Operator 01", "confirm_location")
        self.store.act(cid, "operator", "Operator 01", "check_duplicates")
        self.store.act(cid, "operator", "Operator 01", "approve")
        self.store.act(cid, "operator", "Operator 01", "send_task", responder="SIM-07")
        self.store.act(cid, "responder", "SIM-07", "accept")
        self.store.act(cid, "responder", "SIM-07", "en_route")
        self.store.act(cid, "responder", "SIM-07", "arrived")
        self.store.act(cid, "operator", "Operator 01", "send_summary", facility="ED")
        self.store.act(cid, "facility", "ED", "acknowledge")
        return cid

    def test_close_requires_valid_reason_role_state_and_version(self):
        cid = self._advance_to_acknowledged(self._new_case("+919800000051"))

        # Missing / empty / whitespace-only / oversized reasons rejected
        for bad_reason in (None, "", "   \t\n  ", "x" * (MAX_REASON_LEN + 1)):
            with self.assertRaises(RuleError, msg=f"Should reject reason={bad_reason!r}"):
                self.store.act(cid, "operator", "Operator 01", "close", reason=bad_reason)

        # Unauthorized roles rejected
        with self.assertRaises(RuleError):
            self.store.act(cid, "responder", "SIM-07", "close", reason="done")
        with self.assertRaises(RuleError):
            self.store.act(cid, "facility", "ED", "close", reason="done")

        # Stale version rejected
        cur_ver = self.store.get(cid)["version"]
        with self.assertRaises(ConflictError):
            self.store.act(cid, "operator", "Operator 01", "close", reason="valid reason", expected_version=cur_ver - 1)

        # Invalid state rejected
        early = self._new_case("+919800000052")
        with self.assertRaises(RuleError):
            self.store.act(early, "operator", "Operator 01", "close", reason="too early")

        # Valid closure succeeds and records reason, actor, and timestamp
        closed = self.store.act(cid, "operator", "Operator 01", "close", reason="ED confirmed receipt")
        self.assertEqual(closed["state"], "CLOSED")
        evs = [e for e in self.store.events(cid) if e["action"] == "close"]
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0]["actor"], "Operator 01")
        self.assertEqual(evs[0]["reason"], "ED confirmed receipt")
        self.assertIsNotNone(evs[0]["ts"])

        # Re-closing terminal case rejected
        with self.assertRaises(RuleError):
            self.store.act(cid, "operator", "Operator 01", "close", reason="again")

    def test_escalate_restricted_to_active_and_exception_states(self):
        cid = self._new_case("+919800000053")
        # Not allowed in RECEIVED
        with self.assertRaises(RuleError):
            self.store.act(cid, "operator", "Operator 01", "escalate", reason="too early")

        # Not allowed in UNDER_REVIEW
        self.store.act(cid, "operator", "Operator 01", "start_review")
        with self.assertRaises(RuleError):
            self.store.act(cid, "operator", "Operator 01", "escalate", reason="still in review")

        # Allowed in COORDINATING with valid reason
        self.store.act(cid, "operator", "Operator 01", "verify_callback")
        self.store.act(cid, "operator", "Operator 01", "confirm_location")
        self.store.act(cid, "operator", "Operator 01", "check_duplicates")
        self.store.act(cid, "operator", "Operator 01", "approve")

        for bad_reason in ("", "   ", "z" * (MAX_REASON_LEN + 1)):
            with self.assertRaises(RuleError):
                self.store.act(cid, "operator", "Operator 01", "escalate", reason=bad_reason)
        with self.assertRaises(RuleError):
            self.store.act(cid, "responder", "SIM-07", "escalate", reason="unauth")

        self.store.act(cid, "operator", "Operator 01", "escalate", reason="fallback notified")

        # Not allowed in ACKNOWLEDGED or CLOSED
        ack_cid = self._advance_to_acknowledged(self._new_case("+919800000054"))
        with self.assertRaises(RuleError):
            self.store.act(ack_cid, "operator", "Operator 01", "escalate", reason="already acked")
        self.store.act(ack_cid, "operator", "Operator 01", "close", reason="done")
        with self.assertRaises(RuleError):
            self.store.act(ack_cid, "operator", "Operator 01", "escalate", reason="already closed")

    def test_note_requires_reason_role_and_non_terminal_state(self):
        cid = self._new_case("+919800000055")
        self.store.act(cid, "operator", "Operator 01", "start_review", owner_account_id="op-01")

        # Empty / whitespace / oversized rejected
        for bad_reason in ("", "   ", "n" * (MAX_REASON_LEN + 1)):
            with self.assertRaises(RuleError):
                self.store.act(cid, "operator", "Operator 01", "note", reason=bad_reason)

        # Unauthorized role rejected
        with self.assertRaises(RuleError):
            self.store.act(cid, "responder", "SIM-07", "note", reason="not allowed")

        # Allowed while pre-acknowledgement
        self.store.act(cid, "operator", "Operator 01", "note", reason="coordinating follow-up")

        # Denied after ACKNOWLEDGED and on CLOSED / CANCELLED
        self.store.act(cid, "operator", "Operator 01", "verify_callback")
        self.store.act(cid, "operator", "Operator 01", "confirm_location")
        self.store.act(cid, "operator", "Operator 01", "check_duplicates")
        self.store.act(cid, "operator", "Operator 01", "approve")
        self.store.act(cid, "operator", "Operator 01", "send_task", responder="SIM-07")
        self.store.act(cid, "responder", "SIM-07", "accept")
        self.store.act(cid, "responder", "SIM-07", "en_route")
        self.store.act(cid, "responder", "SIM-07", "arrived")
        self.store.act(cid, "operator", "Operator 01", "send_summary", facility="ED")
        self.store.act(cid, "facility", "ED", "acknowledge")
        with self.assertRaises(RuleError):
            self.store.act(cid, "operator", "Operator 01", "note", reason="post ack note")

        self.store.act(cid, "operator", "Operator 01", "close", reason="complete")
        with self.assertRaises(RuleError):
            self.store.act(cid, "operator", "Operator 01", "note", reason="post close note")

        can_cid = self._new_case("+919800000056")
        self.store.act(can_cid, "operator", "Operator 01", "cancel", reason="duplicate call")
        with self.assertRaises(RuleError):
            self.store.act(can_cid, "operator", "Operator 01", "note", reason="post cancel note")

    def test_concurrent_close_transitions_only_one_wins(self):
        cid = self._advance_to_acknowledged(self._new_case("+919800000057"))
        expected_v = self.store.get(cid)["version"]
        barrier = threading.Barrier(2)

        def _try_close(_):
            barrier.wait()
            try:
                self.store.act(cid, "operator", "Operator 01", "close", reason="closing now", expected_version=expected_v)
                return "ok"
            except (ConflictError, RuleError):
                return "rejected"

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(_try_close, range(2)))

        self.assertEqual(outcomes.count("ok"), 1)
        self.assertEqual(outcomes.count("rejected"), 1)
        self.assertEqual(self.store.get(cid)["state"], "CLOSED")


if __name__ == "__main__":
    unittest.main()
