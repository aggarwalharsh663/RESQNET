"""Deterministic regression tests for Prompt 5: version-aware atomic timeouts & race conditions."""
import threading
import unittest

from resqnet.core import Store


class FakeClock:
    def __init__(self, start=1_000_000.0):
        self.t = start

    def __call__(self):
        return self.t


def _assign_task(s, cid, responder="SIM-07"):
    for a in ("start_review", "verify_callback", "confirm_location", "check_duplicates", "approve"):
        s.act(cid, "operator", "op", a)
    s.act(cid, "operator", "op", "send_task", responder=responder)


class TimeoutRaceTests(unittest.TestCase):
    def setUp(self):
        self.clk = FakeClock()
        self.s = Store(clock=self.clk)
        self.addCleanup(self.s.close)

    def test_accept_timer_expires_cleanly(self):
        cid, _ = self.s.submit_report(12.9, 80.1, 8, "+919800000061", "road_crash")
        _assign_task(self.s, cid)
        self.clk.t += 181
        stalled = self.s.check_timeouts()
        self.assertEqual(stalled, [cid])
        self.assertEqual(self.s.get(cid)["state"], "STALLED")

    def test_old_timer_discarded_after_task_resend(self):
        cid, _ = self.s.submit_report(12.9, 80.1, 8, "+919800000062", "road_crash")
        _assign_task(self.s, cid, responder="SIM-07")
        old_snap = self.s.get(cid)

        # Task is resent immediately before old deadline expires
        self.clk.t += 179
        self.s.act(cid, "operator", "op", "send_task", responder="SIM-03", reason="reassigned before expiry")

        # Now clock passes the OLD deadline, but NOT the new one
        self.clk.t += 5
        applied = self.s.apply_timeout_candidate(cid, "COORDINATING", old_snap["version"], old_snap["task_sent"])
        self.assertFalse(applied)
        self.assertEqual(self.s.get(cid)["state"], "COORDINATING")
        self.assertEqual(self.s.get(cid)["responder"], "SIM-03")

    def test_old_timer_discarded_after_responder_position_update(self):
        cid, _ = self.s.submit_report(12.9, 80.1, 8, "+919800000063", "road_crash")
        _assign_task(self.s, cid, responder="SIM-07")
        self.s.act(cid, "responder", "SIM-07", "accept")
        self.s.act(cid, "responder", "SIM-07", "en_route")
        old_snap = self.s.get(cid)

        # Responder submits a position update immediately before stale timer expires
        self.clk.t += 595
        self.s.act(cid, "responder", "SIM-07", "position_update", reason="2 min away")

        # Delayed timer from old snapshot runs after the update
        self.clk.t += 10
        applied = self.s.apply_timeout_candidate(cid, "EN_ROUTE", old_snap["version"], old_snap["last_update"])
        self.assertFalse(applied)
        self.assertEqual(self.s.get(cid)["state"], "EN_ROUTE")

    def test_two_workers_racing_stall_exactly_once(self):
        cid, _ = self.s.submit_report(12.9, 80.1, 8, "+919800000064", "road_crash")
        _assign_task(self.s, cid)
        snap = self.s.get(cid)
        self.clk.t += 181

        results = []
        barrier = threading.Barrier(4)

        def worker():
            barrier.wait()
            results.append(self.s.apply_timeout_candidate(cid, "COORDINATING", snap["version"], snap["task_sent"]))

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(results.count(True), 1)
        self.assertEqual(results.count(False), 3)
        stall_events = [e for e in self.s.events(cid) if e["action"] == "stall"]
        self.assertEqual(len(stall_events), 1)

    def test_repeated_timeout_and_ack_overdue_are_idempotent(self):
        cid, _ = self.s.submit_report(12.9, 80.1, 8, "+919800000065", "road_crash")
        _assign_task(self.s, cid)
        self.s.act(cid, "responder", "SIM-07", "accept")
        self.s.act(cid, "responder", "SIM-07", "en_route")
        self.s.act(cid, "responder", "SIM-07", "arrived")
        self.s.act(cid, "operator", "op", "send_summary", facility="ED")
        self.clk.t += 301

        # Calling check_timeouts repeatedly (simulating restart / duplicate worker runs) only flags once
        self.s.check_timeouts()
        self.s.check_timeouts()
        self.s.check_timeouts()
        flags = [e for e in self.s.events(cid) if e["action"] == "flag_ack_overdue"]
        self.assertEqual(len(flags), 1)


if __name__ == "__main__":
    unittest.main()
