"""Regression tests for Prompt 2: DB-backed, identity- & payload-bound idempotency security."""
import http.client
import json
import threading
import unittest
from http.server import ThreadingHTTPServer

import server
from resqnet.core import Store, ConflictError, request_fingerprint


class FakeClock:
    def __init__(self, start=1_000_000.0):
        self.t = start

    def __call__(self):
        return self.t


class IdempotencyCoreTests(unittest.TestCase):
    def setUp(self):
        self.clk = FakeClock()
        self.s = Store(clock=self.clk)
        self.addCleanup(self.s.close)

    def test_same_key_same_user_different_payload_conflicts(self):
        fp1 = request_fingerprint({"action": "verify_callback"})
        fp2 = request_fingerprint({"action": "confirm_location"})
        mode, _ = self.s.reserve_idempotency("action:RQ-1042", "op-02", "k1", fp1)
        self.assertEqual(mode, "execute")
        self.s.complete_idempotency("action:RQ-1042", "op-02", "k1", 200, {"ok": True})
        with self.assertRaises(ConflictError):
            self.s.reserve_idempotency("action:RQ-1042", "op-02", "k1", fp2)

    def test_same_key_different_users_isolated(self):
        fp = request_fingerprint({"action": "accept"})
        m1, _ = self.s.reserve_idempotency("action:RQ-1042", "resp-sim-07", "shared-key", fp)
        self.assertEqual(m1, "execute")
        self.s.complete_idempotency("action:RQ-1042", "resp-sim-07", "shared-key", 200, {"owner": "SIM-07"})

        m2, cached = self.s.reserve_idempotency("action:RQ-1042", "resp-sim-03", "shared-key", fp)
        self.assertEqual(m2, "execute")
        self.assertIsNone(cached)

    def test_same_key_different_operation_isolated(self):
        fp = request_fingerprint({"x": 1})
        self.s.reserve_idempotency("action:RQ-1042", "op-02", "op-key", fp)
        self.s.complete_idempotency("action:RQ-1042", "op-02", "op-key", 200, {"case": "RQ-1042"})
        mode, _ = self.s.reserve_idempotency("action:RQ-1043", "op-02", "op-key", fp)
        self.assertEqual(mode, "execute")

    def test_in_progress_and_aborted_reservation(self):
        fp = request_fingerprint({"a": 1})
        m1, _ = self.s.reserve_idempotency("submit_report", "anon:1", "k-race", fp)
        self.assertEqual(m1, "execute")
        # While in progress, a concurrent request with same key is rejected (409)
        with self.assertRaises(ConflictError):
            self.s.reserve_idempotency("submit_report", "anon:1", "k-race", fp)
        # After failure/abort, key is released so retry can execute cleanly
        self.s.abort_idempotency("submit_report", "anon:1", "k-race")
        m2, _ = self.s.reserve_idempotency("submit_report", "anon:1", "k-race", fp)
        self.assertEqual(m2, "execute")

    def test_concurrent_reservations_execute_at_most_once(self):
        fp = request_fingerprint({"op": "submit"})
        results = []
        barrier = threading.Barrier(6)

        def worker():
            barrier.wait()
            try:
                mode, _ = self.s.reserve_idempotency("submit_report", "anon:race", "k-conc", fp)
                results.append(mode)
            except ConflictError:
                results.append("conflict")

        threads = [threading.Thread(target=worker) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(results.count("execute"), 1)
        self.assertEqual(results.count("conflict"), 5)

    def test_expired_record_cannot_replay(self):
        fp = request_fingerprint({"op": "submit"})
        self.s.reserve_idempotency("submit_report", "anon:1", "k-exp", fp, ttl_s=60)
        self.s.complete_idempotency("submit_report", "anon:1", "k-exp", 201, {"id": "RQ-1042"})
        self.clk.t += 61
        mode, cached = self.s.reserve_idempotency("submit_report", "anon:1", "k-exp", fp, ttl_s=60)
        self.assertEqual(mode, "execute")
        self.assertIsNone(cached)

    def test_complete_idempotency_strips_tokens(self):
        fp = request_fingerprint({"op": "submit"})
        self.s.reserve_idempotency("submit_report", "anon:1", "k-tok", fp)
        self.s.complete_idempotency("submit_report", "anon:1", "k-tok", 201, {
            "id": "RQ-1042", "token": "SECRET-TOKEN", "witness_token": "SECRET-WITNESS",
        })
        raw = self.s.db.execute(
            "SELECT response_json FROM idempotency_keys WHERE idem_key='k-tok'"
        ).fetchone()[0]
        self.assertNotIn("SECRET-TOKEN", raw)
        self.assertNotIn("SECRET-WITNESS", raw)
        self.assertNotIn("witness_token", raw)


class IdempotencyHttpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig_store = server.store
        cls.test_store = Store()
        cls.test_store.provision_account("op-02", "operator", "Operator 02", "OpPass!Idem2026")
        server.store = cls.test_store
        server.limiter.reset()
        server.sessions.reset()
        cls.op_sess = server.issue_session("operator", "Operator 02", account_id="op-02")
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.test_store.close()
        server.store = cls._orig_store
        server.limiter.reset()
        server.sessions.reset()

    def setUp(self):
        server.limiter.reset()
        server.idempotency.reset()

    def _req(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        hdrs = dict(headers or {})
        payload = json.dumps(body).encode("utf-8") if body is not None else None
        if payload is not None:
            hdrs.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=payload, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, json.loads(data)

    def test_replayed_report_never_discloses_witness_token(self):
        body = {"lat": 12.9, "lon": 80.1, "accuracy_m": 5, "callback": "+919800000081", "incident_type": "road_crash"}
        hdrs = {"Idempotency-Key": "rep-key-1"}
        s1, d1 = self._req("POST", "/api/reports", body=body, headers=hdrs)
        self.assertEqual(s1, 201)
        self.assertIn("token", d1)

        # Replay with identical payload returns same ID WITHOUT witness token
        s2, d2 = self._req("POST", "/api/reports", body=body, headers=hdrs)
        self.assertEqual(s2, 201)
        self.assertEqual(d2["id"], d1["id"])
        self.assertTrue(d2.get("replayed"))
        self.assertNotIn("token", d2)

        # Reuse same key with DIFFERENT payload -> 409 Conflict
        body2 = {**body, "callback": "+919800000082"}
        s3, _ = self._req("POST", "/api/reports", body=body2, headers=hdrs)
        self.assertEqual(s3, 409)

    def test_replayed_action_rejects_different_action_payload(self):
        cid, _ = self.test_store.submit_report(12.9, 80.1, 5, "+919800000083", "road_crash")
        op = {"Authorization": f"Bearer {self.op_sess['token']}", "Idempotency-Key": "act-key-1"}

        s1, d1 = self._req("POST", f"/api/cases/{cid}/actions", body={"action": "start_review"}, headers=op)
        self.assertEqual(s1, 200)
        self.assertEqual(d1["state"], "UNDER_REVIEW")

        # Exact same replay returns 200 replayed
        s2, d2 = self._req("POST", f"/api/cases/{cid}/actions", body={"action": "start_review"}, headers=op)
        self.assertEqual(s2, 200)
        self.assertTrue(d2.get("replayed"))

        # Different action with SAME Idempotency-Key -> 409 Conflict (never silently succeeds!)
        s3, _ = self._req("POST", f"/api/cases/{cid}/actions", body={"action": "verify_callback"}, headers=op)
        self.assertEqual(s3, 409)
        self.assertEqual(self.test_store.get(cid)["callback_verified"], 0)


if __name__ == "__main__":
    unittest.main()
