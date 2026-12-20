"""Regression tests for Prompt 6: landmark/context redaction & URL-free witness tokens."""
import http.client
import json
from pathlib import Path
import threading
import unittest
from http.server import ThreadingHTTPServer

import server
from resqnet.core import Store, redact_sensitive


class PrivacyHardeningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig_store = server.store
        cls.test_store = Store()
        cls.test_store.provision_account("op-02", "operator", "Operator 02", "OpPass!Priv2026")
        cls.test_store.provision_account("fac-city", "facility", "City Hospital ED (simulated)", "FacPass!Priv2026")
        server.store = cls.test_store
        server.limiter.reset()
        server.sessions.reset()
        cls.op_tok = server.issue_session("operator", "Operator 02", account_id="op-02")["token"]
        cls.fac_tok = server.issue_session("facility", "City Hospital ED (simulated)", account_id="fac-city")["token"]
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

    def _req(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        hdrs = dict(headers or {})
        payload = json.dumps(body).encode("utf-8") if body is not None else None
        if payload is not None:
            hdrs.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=payload, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        rh = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        return resp.status, rh, data

    def test_unicode_and_zero_width_redaction(self):
        # Fullwidth digits + zero-width space inside phone number + PAN + Aadhaar + flat address
        sample = "Call \uff19\uff18\u200b\uff17\uff16\uff15\uff14\uff13\uff12\uff11\uff10, PAN ABCDE1234F, ID 1234 5678 9012, Flat No 12B, test@mail.com"
        clean = redact_sensitive(sample)
        self.assertNotIn("9876543210", clean)
        self.assertNotIn("ABCDE1234F", clean)
        self.assertNotIn("1234 5678 9012", clean)
        self.assertNotIn("12B", clean)
        self.assertNotIn("test@mail.com", clean)
        self.assertIn("[redacted-phone]", clean)
        self.assertIn("[redacted-id]", clean)
        self.assertIn("[redacted-address]", clean)
        self.assertIn("[redacted-email]", clean)

    def test_landmark_and_context_redacted_in_facility_and_export(self):
        cid, tok = self.test_store.submit_report(
            12.91654, 80.10067, 8, "+919800000095", "road_crash",
            landmark="Near Flat 402, call 9876543210",
            context="Witness mail a@b.com PAN ABCDE1234F",
        )
        for a in ("start_review", "verify_callback", "confirm_location", "check_duplicates", "approve"):
            self.test_store.act(cid, "operator", "Operator 02", a)
        self.test_store.act(cid, "operator", "Operator 02", "send_task", responder="SIM-07")
        for a in ("accept", "en_route"):
            self.test_store.act(cid, "responder", "SIM-07", a)
        self.test_store.act(cid, "operator", "Operator 02", "send_summary", facility="City Hospital ED (simulated)")

        # Facility view redacts BOTH landmark and context and never exposes callback/token
        st, _, raw = self._req("GET", "/api/handoffs", headers={"Authorization": f"Bearer {self.fac_tok}"})
        self.assertEqual(st, 200)
        txt = raw.decode("utf-8")
        self.assertNotIn("9876543210", txt)
        self.assertNotIn("402", txt)
        self.assertNotIn("a@b.com", txt)
        self.assertNotIn("ABCDE1234F", txt)
        self.assertNotIn("+919800000095", txt)
        self.assertNotIn(tok, txt)

        # Export redacts landmark/context, strips token, masks callback, coarsens coordinates to 3 decimals
        st, _, raw = self._req("GET", "/api/export?limit=10", headers={"Authorization": f"Bearer {self.op_tok}"})
        self.assertEqual(st, 200)
        exp = json.loads(raw)
        row = next(x for x in exp["cases"] if x["id"] == cid)
        self.assertEqual(row["lat"], 12.917)
        self.assertEqual(row["lon"], 80.101)
        self.assertNotIn("witness_token", row)
        self.assertNotIn("9876543210", row["landmark"])
        self.assertNotIn("402", row["landmark"])
        self.assertNotIn("ABCDE1234F", row["context"])

    def test_witness_token_never_in_url_and_frontend_clean(self):
        cid, tok = self.test_store.submit_report(12.9, 80.1, 8, "+919800000096", "road_crash")
        # Query string token rejected with 400
        st, hdrs, _ = self._req("GET", f"/api/reports/{cid}?token={tok}")
        self.assertEqual(st, 400)
        self.assertEqual(hdrs.get("referrer-policy"), "no-referrer")
        self.assertEqual(hdrs.get("cache-control"), "no-store")
        # Missing header rejected with 401
        st, _, _ = self._req("POST", f"/api/reports/{cid}/status", body={})
        self.assertEqual(st, 401)
        # Valid header works on POST /status and GET
        st, _, _ = self._req("POST", f"/api/reports/{cid}/status", body={}, headers={"X-Witness-Token": tok})
        self.assertEqual(st, 200)
        st, _, _ = self._req("GET", f"/api/reports/{cid}", headers={"Authorization": f"Witness {tok}"})
        self.assertEqual(st, 200)
        # Frontend JS contains no ?token= URL interpolation
        js = Path("static/app.js").read_text(encoding="utf-8")
        self.assertNotIn("?token=", js)


if __name__ == "__main__":
    unittest.main()
