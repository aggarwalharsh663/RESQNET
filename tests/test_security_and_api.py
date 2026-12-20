"""Security, validation, and live HTTP API integration tests for RESQNET PoC."""
import http.client
import json
import threading
import unittest
from http.server import ThreadingHTTPServer

import server
from resqnet.core import Store, RuleError, RateLimitError, haversine_m


class CoreSecurityAndEdgeTests(unittest.TestCase):
    def setUp(self):
        self.s = Store()
        self.addCleanup(self.s.close)

    def test_nan_inf_and_invalid_accuracy_rejected(self):
        for lat, lon, acc in [
            ("nan", 80.0, 5),
            ("inf", 80.0, 5),
            (12.9, "-inf", 5),
            (12.9, 80.0, "abc"),
            (12.9, 80.0, -1),
            (12.9, 80.0, "nan"),
            (12.9, 80.0, 9999999),
        ]:
            with self.assertRaises(RuleError):
                self.s.submit_report(lat, lon, acc, "+919800000021", "road_crash")

    def test_haversine_antipodal_no_domain_error(self):
        d = haversine_m(0.0, 0.0, 0.0, 180.0)
        self.assertGreater(d, 20_000_000)

    def test_sqli_payload_stored_safely_as_literal(self):
        payload = "'; DROP TABLE cases; --"
        cid, tok = self.s.submit_report(12.9, 80.1, 5, "+919800000021", "road_crash", landmark=payload, context=payload)
        c = self.s.get(cid)
        self.assertEqual(c["landmark"], payload)
        self.assertEqual(self.s.witness_view(cid, tok)["state"], "RECEIVED")
        self.assertEqual(len(self.s.all_cases()), 1)

    def test_merge_into_self_and_terminal_rejected(self):
        a, _ = self.s.submit_report(12.9, 80.1, 5, "+919800000021", "road_crash")
        b, _ = self.s.submit_report(12.9001, 80.1001, 5, "+919800000022", "road_crash")
        with self.assertRaises(RuleError):
            self.s.act(a, "operator", "op", "merge_into", reason="self", target=a)
        with self.assertRaises(RuleError):
            self.s.act(a, "operator", "op", "merge_into", reason="empty", target="")
        self.s.act(b, "operator", "op", "cancel", reason="false alarm")
        with self.assertRaises(RuleError):
            self.s.act(a, "operator", "op", "merge_into", reason="cancelled target", target=b)

    def test_witness_token_entropy(self):
        _, tok = self.s.submit_report(12.9, 80.1, 5, "+919800000021", "road_crash")
        self.assertGreaterEqual(len(tok), 32)

    def test_rate_limit_raises_rate_limit_error(self):
        for _ in range(3):
            self.s.submit_report(12.9, 80.1, 5, "+919800000021", "road_crash")
        with self.assertRaises(RateLimitError):
            self.s.submit_report(12.9, 80.1, 5, "+919800000021", "road_crash")

    def test_reason_and_text_fields_truncated(self):
        cid, _ = self.s.submit_report(12.9, 80.1, 5, "+919800000021", "road_crash", landmark="L" * 500, context="C" * 500)
        c = self.s.get(cid)
        self.assertEqual(len(c["landmark"]), 120)
        self.assertEqual(len(c["context"]), 280)
        with self.assertRaises(RuleError):
            self.s.act(cid, "operator", "op", "cancel", reason="R" * 1000)
        self.s.act(cid, "operator", "op", "cancel", reason="R" * 500)
        ev = self.s.events(cid)[-1]
        self.assertEqual(len(ev["reason"]), 500)


class HttpApiSecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig_store = server.store
        cls.test_store = Store()
        server.provision_default_accounts(cls.test_store, production=False)
        server.store = cls.test_store
        server.limiter.reset()
        server.sessions.reset()
        server.idempotency.reset()
        cls.op_sess = server.issue_session("operator", "Operator 02")
        cls.resp_sess = server.issue_session("responder", "SIM-07")
        cls.fac_sess = server.issue_session("facility", "City Hospital ED (simulated)")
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

    def setUp(self):
        server.limiter.reset()

    def _req(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        hdrs = dict(headers or {})
        payload = None
        if body is not None:
            if isinstance(body, (dict, list)):
                payload = json.dumps(body).encode("utf-8")
                hdrs.setdefault("Content-Type", "application/json")
            elif isinstance(body, str):
                payload = body.encode("utf-8")
            else:
                payload = body
        conn.request(method, path, body=payload, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        res_headers = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        return resp.status, res_headers, data

    def test_security_headers_on_index_and_api(self):
        for path in ("/", "/api/config"):
            status, hdrs, _ = self._req("GET", path)
            self.assertEqual(status, 200)
            self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
            self.assertEqual(hdrs.get("x-frame-options"), "DENY")
            self.assertEqual(hdrs.get("referrer-policy"), "no-referrer")
            self.assertIn("content-security-policy", hdrs)
            self.assertIn("script-src 'self'", hdrs["content-security-policy"])

    def test_auth_401_and_rbac_403(self):
        status, _, _ = self._req("GET", "/api/cases")
        self.assertEqual(status, 401)
        status, _, _ = self._req("GET", "/api/cases", headers={"Authorization": "Bearer wrong"})
        self.assertEqual(status, 401)
        # Missing Bearer prefix rejected
        status, _, _ = self._req("GET", "/api/cases", headers={"Authorization": "op-demo"})
        self.assertEqual(status, 401)
        # Responder cannot access operator view
        status, _, _ = self._req("GET", "/api/cases", headers={"Authorization": f"Bearer {self.resp_sess['token']}"})
        self.assertEqual(status, 403)
        # Facility cannot access audit log
        status, _, _ = self._req("GET", "/api/audit", headers={"Authorization": f"Bearer {self.fac_sess['token']}"})
        self.assertEqual(status, 403)

    def test_path_traversal_and_methods_blocked(self):
        for p in ("/static/../../server.py", "/static/%2e%2e/server.py", "/static/../resqnet/core.py"):
            status, _, _ = self._req("GET", p)
            self.assertEqual(status, 404)
        for method in ("PUT", "DELETE", "PATCH"):
            status, _, _ = self._req(method, "/api/cases")
            self.assertEqual(status, 405)

    def test_malformed_and_oversized_bodies(self):
        status, _, _ = self._req("POST", "/api/reports", body="{not json", headers={"Content-Type": "application/json"})
        self.assertEqual(status, 400)
        status, _, _ = self._req("POST", "/api/reports", body=[1, 2, 3])
        self.assertEqual(status, 400)
        status, _, _ = self._req("POST", "/api/reports", body="x" * 10005)
        self.assertEqual(status, 413)
        status, _, _ = self._req("POST", "/api/reports", body=b"", headers={"Content-Length": "-5"})
        self.assertEqual(status, 400)

    def test_end_to_end_api_and_privacy(self):
        # Submit report
        status, _, data = self._req("POST", "/api/reports", body={
            "lat": 12.9165, "lon": 80.1006, "accuracy_m": 8,
            "callback": "+919800000077", "incident_type": "road_crash",
            "landmark": "Test junction", "context": "<script>alert(1)</script>",
        })
        self.assertEqual(status, 201)
        rep = json.loads(data)
        cid, tok = rep["id"], rep["token"]

        # Witness token in URL query string MUST be rejected
        status, _, _ = self._req("GET", f"/api/reports/{cid}?token={tok}")
        self.assertEqual(status, 400)
        # Witness view via X-Witness-Token header (bad token -> 403, valid -> 200)
        status, _, _ = self._req("POST", f"/api/reports/{cid}/status", body={}, headers={"X-Witness-Token": "bad"})
        self.assertEqual(status, 403)
        status, _, data = self._req("POST", f"/api/reports/{cid}/status", body={}, headers={"X-Witness-Token": tok})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data)["state"], "RECEIVED")

        op = {"Authorization": f"Bearer {self.op_sess['token']}"}
        resp = {"Authorization": f"Bearer {self.resp_sess['token']}"}
        fac = {"Authorization": f"Bearer {self.fac_sess['token']}"}

        # Operator list hides witness_token and returns bounded page
        status, _, data = self._req("GET", "/api/cases", headers=op)
        self.assertEqual(status, 200)
        cases = json.loads(data)["items"]
        self.assertTrue(all("witness_token" not in c for c in cases))

        # Full workflow through API
        for action in ("start_review", "verify_callback", "confirm_location", "check_duplicates", "approve"):
            status, _, data = self._req("POST", f"/api/cases/{cid}/actions", body={"action": action}, headers=op)
            self.assertEqual(status, 200)
            self.assertNotIn("witness_token", json.loads(data))

        status, _, _ = self._req("POST", f"/api/cases/{cid}/actions", body={"action": "send_task", "responder": "SIM-07"}, headers=op)
        self.assertEqual(status, 200)

        for action in ("accept", "en_route", "arrived"):
            status, _, _ = self._req("POST", f"/api/cases/{cid}/actions", body={"action": action}, headers=resp)
            self.assertEqual(status, 200)

        status, _, _ = self._req("POST", f"/api/cases/{cid}/actions",
                                 body={"action": "send_summary", "facility": "City Hospital ED (simulated)"}, headers=op)
        self.assertEqual(status, 200)

        # Facility view hides callback number
        status, _, data = self._req("GET", "/api/handoffs", headers=fac)
        self.assertEqual(status, 200)
        hs = json.loads(data)["items"]
        self.assertTrue(all("callback" not in h for h in hs))

        # Acknowledge & close
        status, _, _ = self._req("POST", f"/api/cases/{cid}/actions", body={"action": "acknowledge"}, headers=fac)
        self.assertEqual(status, 200)
        status, _, _ = self._req(
            "POST", f"/api/cases/{cid}/actions",
            body={"action": "close", "reason": "hospital acknowledged receipt"}, headers=op,
        )
        self.assertEqual(status, 200)

    def test_ip_rate_limit_enforced_429(self):
        statuses = []
        for i in range(32):
            phone = f"+91980000{i:04d}"
            st, hdrs, _ = self._req("POST", "/api/reports", body={
                "lat": 12.9, "lon": 80.1, "accuracy_m": 5, "callback": phone, "incident_type": "road_crash",
            })
            statuses.append(st)
            if st == 429:
                self.assertIn("retry-after", hdrs)
        self.assertIn(429, statuses)


if __name__ == "__main__":
    unittest.main()
