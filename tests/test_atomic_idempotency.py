"""Deterministic failure-injection & concurrency tests for crash-atomic idempotency."""
import json
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

from resqnet.core import ConflictError, Store


class AtomicIdempotencyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.tmp.name) / "atomic_idem.db")
        self.store = Store(self.db_path)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def _idem_count(self):
        with self.store.lock:
            return self.store.db.execute("SELECT COUNT(*) FROM idempotency_keys").fetchone()[0]

    def _case_count(self):
        with self.store.lock:
            return self.store.db.execute("SELECT COUNT(*) FROM cases").fetchone()[0]

    def _event_count(self, cid):
        with self.store.lock:
            return self.store.db.execute("SELECT COUNT(*) FROM events WHERE case_id=?", (cid,)).fetchone()[0]

    def test_submit_crash_before_business_action_leaves_no_partial_state(self):
        idem = ("submit_report", "anon:u1", "k-pre", "fp-pre", 300)
        with mock.patch.object(self.store, "_next_id", side_effect=RuntimeError("crash before insert")):
            with self.assertRaises(RuntimeError):
                self.store.submit_report_idempotent(
                    12.9165, 80.1006, 10, "+919800000021", "road_crash", idempotency=idem
                )
        self.assertEqual(self._case_count(), 0)
        self.assertEqual(self._idem_count(), 0)

        # Retry succeeds cleanly once fault is cleared
        mode, (code, payload) = self.store.submit_report_idempotent(
            12.9165, 80.1006, 10, "+919800000021", "road_crash", idempotency=idem
        )
        self.assertEqual(mode, "executed")
        self.assertEqual(code, 201)
        self.assertEqual(self._case_count(), 1)
        self.assertEqual(self._idem_count(), 1)

    def test_submit_crash_after_insert_before_completion_rolls_back_both(self):
        idem = ("submit_report", "anon:u1", "k-mid", "fp-mid", 300)
        with mock.patch.object(
            self.store, "_store_completed_idempotency_in_tx", side_effect=RuntimeError("simulated crash")
        ):
            with self.assertRaises(RuntimeError):
                self.store.submit_report_idempotent(
                    12.9165, 80.1006, 10, "+919800000021", "road_crash", idempotency=idem
                )
        # Neither the case nor the idempotency row may survive
        self.assertEqual(self._case_count(), 0)
        self.assertEqual(self._idem_count(), 0)

        # Retry creates exactly 1 case and 1 completed idempotency record
        mode, (code, payload) = self.store.submit_report_idempotent(
            12.9165, 80.1006, 10, "+919800000021", "road_crash", idempotency=idem
        )
        self.assertEqual(mode, "executed")
        self.assertEqual(code, 201)
        self.assertIn("token", payload)
        self.assertEqual(self._case_count(), 1)
        self.assertEqual(self._idem_count(), 1)

        # Cached replay JSON must NEVER contain witness token
        with self.store.lock:
            row = self.store.db.execute(
                "SELECT status, response_json FROM idempotency_keys WHERE idem_key='k-mid'"
            ).fetchone()
        self.assertEqual(row["status"], "completed")
        cached = json.loads(row["response_json"])
        self.assertNotIn("token", cached)
        self.assertNotIn("witness_token", cached)

    def test_act_transition_and_note_crash_after_action_roll_back_atomically(self):
        cid, _ = self.store.submit_report(12.9165, 80.1006, 10, "+919800000021", "road_crash")
        before_events = self._event_count(cid)
        idem_trans = (f"action:{cid}", "op-01", "k-trans", "fp-trans", 300)

        # Crash on transition action right after DB write, before completion record
        with mock.patch.object(
            self.store, "_store_completed_idempotency_in_tx", side_effect=RuntimeError("crash after transition")
        ):
            with self.assertRaises(RuntimeError):
                self.store.act_idempotent(cid, "operator", "Operator 01", "start_review", idempotency=idem_trans)

        c = self.store.get(cid)
        self.assertEqual(c["state"], "RECEIVED")
        self.assertEqual(c["version"], 1)
        self.assertEqual(self._event_count(cid), before_events)
        self.assertEqual(self._idem_count(), 0)

        # Now succeed transition
        mode, (code, c) = self.store.act_idempotent(cid, "operator", "Operator 01", "start_review", idempotency=idem_trans)
        self.assertEqual(mode, "executed")
        self.assertEqual(code, 200)
        self.assertEqual(c["state"], "UNDER_REVIEW")
        events_after_review = self._event_count(cid)

        # Crash on note action right after _note write, before completion record
        idem_note = (f"action:{cid}", "op-01", "k-note", "fp-note", 300)
        with mock.patch.object(
            self.store, "_store_completed_idempotency_in_tx", side_effect=RuntimeError("crash after note")
        ):
            with self.assertRaises(RuntimeError):
                self.store.act_idempotent(cid, "operator", "Operator 01", "verify_callback", idempotency=idem_note)

        c = self.store.get(cid)
        self.assertFalse(c["callback_verified"])
        self.assertEqual(self._event_count(cid), events_after_review)
        # Only the transition idempotency key exists
        self.assertEqual(self._idem_count(), 1)

    def test_crash_after_completion_before_commit_rolls_back_both(self):
        idem = ("submit_report", "anon:u1", "k-commit", "fp-commit", 300)
        orig_store_completed = self.store._store_completed_idempotency_in_tx

        def _write_then_abort(*args, **kwargs):
            orig_store_completed(*args, **kwargs)
            # Simulate a failure right after writing the completion row, before COMMIT
            raise RuntimeError("crash before commit")

        with mock.patch.object(self.store, "_store_completed_idempotency_in_tx", side_effect=_write_then_abort):
            with self.assertRaises(RuntimeError):
                self.store.submit_report_idempotent(
                    12.9165, 80.1006, 10, "+919800000021", "road_crash", idempotency=idem
                )

        # Both business action and completion record must be rolled back
        self.assertEqual(self._case_count(), 0)
        self.assertEqual(self._idem_count(), 0)

    def test_concurrent_duplicate_requests_execute_exactly_once(self):
        idem = ("submit_report", "anon:u1", "k-conc", "fp-conc", 300)
        barrier = threading.Barrier(6)

        def _worker(_):
            barrier.wait()
            return self.store.submit_report_idempotent(
                12.9165, 80.1006, 10, "+919800000021", "road_crash", idempotency=idem
            )

        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(_worker, range(6)))

        modes = [r[0] for r in results]
        self.assertEqual(modes.count("executed"), 1)
        self.assertEqual(modes.count("replay"), 5)
        self.assertEqual(self._case_count(), 1)
        self.assertEqual(self._idem_count(), 1)

    def test_payload_caller_scope_isolation_and_restart_persistence(self):
        idem_a = ("submit_report", "owner-a", "shared-key", "fp-1", 300)
        idem_b_diff_owner = ("submit_report", "owner-b", "shared-key", "fp-1", 300)
        idem_a_diff_fp = ("submit_report", "owner-a", "shared-key", "fp-2", 300)

        mode_a, (_, pay_a) = self.store.submit_report_idempotent(
            12.9165, 80.1006, 10, "+919800000021", "road_crash", idempotency=idem_a
        )
        self.assertEqual(mode_a, "executed")

        # Same key + same owner + different payload -> ConflictError
        with self.assertRaises(ConflictError):
            self.store.submit_report_idempotent(
                12.9165, 80.1006, 10, "+919800000021", "road_crash", idempotency=idem_a_diff_fp
            )

        # Same key + different owner -> isolated execution (does not disclose owner-a result)
        mode_b, (_, pay_b) = self.store.submit_report_idempotent(
            12.9165, 80.1006, 10, "+919800000021", "road_crash", idempotency=idem_b_diff_owner
        )
        self.assertEqual(mode_b, "executed")
        self.assertNotEqual(pay_a["id"], pay_b["id"])

        # Same key + different operation (scope) -> isolated
        idem_action = (f"action:{pay_a['id']}", "owner-a", "shared-key", "fp-1", 300)
        mode_act, _ = self.store.act_idempotent(
            pay_a["id"], "operator", "Operator 01", "start_review", idempotency=idem_action
        )
        self.assertEqual(mode_act, "executed")

        # Simulate restart (close and reopen persistent DB)
        self.store.close()
        self.store = Store(self.db_path)

        # Replay after restart returns committed result without creating another case
        cases_before = self._case_count()
        mode_replay, (code, rep) = self.store.submit_report_idempotent(
            12.9165, 80.1006, 10, "+919800000021", "road_crash", idempotency=idem_a
        )
        self.assertEqual(mode_replay, "replay")
        self.assertEqual(code, 201)
        self.assertEqual(rep["id"], pay_a["id"])
        self.assertNotIn("token", rep)
        self.assertEqual(self._case_count(), cases_before)


if __name__ == "__main__":
    unittest.main()
