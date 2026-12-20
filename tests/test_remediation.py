"""Remediation regression tests covering Phases 1 through 9."""
import http.client
import json
from pathlib import Path
import sqlite3
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
import zipfile

import build_release
import server
from resqnet.core import (
    Store, RuleError, ConflictError, haversine_m,
)


class FakeClock:
    def __init__(self, start=1_000_000.0):
        self.t = start

    def __call__(self):
        return self.t


def _ready(s, cid, responder="SIM-07"):
    for a in ("start_review", "verify_callback", "confirm_location", "check_duplicates", "approve"):
        s.act(cid, "operator", "op", a)
    s.act(cid, "operator", "op", "send_task", responder=responder)


class RemediationCoreTests(unittest.TestCase):
    def setUp(self):
        self.clk = FakeClock()
        self.s = Store(clock=self.clk)
        self.addCleanup(self.s.close)

    def test_stalled_send_task_requires_escalation_and_reason(self):
        cid, _ = self.s.submit_report(12.9, 80.1, 8, "+919800000011", "road_crash")
        _ready(self.s, cid)
        self.clk.t += 181
        self.s.check_timeouts()
        self.assertEqual(self.s.get(cid)["state"], "STALLED")
        # Blocked without escalation
        with self.assertRaises(RuleError):
            self.s.act(cid, "operator", "op", "send_task", responder="SIM-03", reason="retry")
        # Escalate first, then blocked without reason
        self.s.act(cid, "operator", "op", "escalate", reason="fallback contacted")
        with self.assertRaises(RuleError):
            self.s.act(cid, "operator", "op", "send_task", responder="SIM-03")
        # Allowed once escalated with reason
        self.s.act(cid, "operator", "op", "send_task", responder="SIM-03", reason="reassigned after escalation")
        self.assertEqual(self.s.get(cid)["state"], "COORDINATING")

    def test_optimistic_concurrency_conflict_rejected(self):
        cid, _ = self.s.submit_report(12.9, 80.1, 8, "+919800000012", "road_crash")
        v1 = self.s.get(cid)["version"]
        self.s.act(cid, "operator", "op", "start_review", expected_version=v1)
        with self.assertRaises(ConflictError):
            self.s.act(cid, "operator", "op", "verify_callback", expected_version=v1)

    def test_landmark_change_invalidates_duplicate_check(self):
        cid, _ = self.s.submit_report(12.9, 80.1, 8, "+919800000013", "road_crash", landmark="Old pin")
        self.s.act(cid, "operator", "op", "start_review")
        self.s.act(cid, "operator", "op", "verify_callback")
        self.s.act(cid, "operator", "op", "check_duplicates")
        self.s.act(cid, "operator", "op", "confirm_location", landmark="Corrected pin 2km away")
        self.assertEqual(self.s.get(cid)["duplicates_checked"], 0)
        with self.assertRaises(RuleError):
            self.s.act(cid, "operator", "op", "approve")

    def test_merge_into_acknowledged_rejected(self):
        a, _ = self.s.submit_report(12.9, 80.1, 8, "+919800000014", "road_crash")
        b, _ = self.s.submit_report(12.9001, 80.1001, 8, "+919800000015", "road_crash")
        _ready(self.s, a)
        for act in ("accept", "en_route", "arrived"):
            self.s.act(a, "responder", "SIM-07", act)
        self.s.act(a, "operator", "op", "send_summary", facility="ED")
        self.s.act(a, "facility", "ED", "acknowledge")
        with self.assertRaises(RuleError):
            self.s.act(b, "operator", "op", "merge_into", reason="dup", target=a)

    def test_arrived_case_can_be_cancelled_with_reason(self):
        cid, _ = self.s.submit_report(12.9, 80.1, 8, "+919800000016", "road_crash")
        _ready(self.s, cid)
        for act in ("accept", "en_route", "arrived"):
            self.s.act(cid, "responder", "SIM-07", act)
        with self.assertRaises(RuleError):
            self.s.act(cid, "operator", "op", "cancel")
        self.s.act(cid, "operator", "op", "cancel", reason="patient left scene before summary")
        self.assertEqual(self.s.get(cid)["state"], "CANCELLED")

    def test_second_facility_summary_gets_fresh_overdue_flag(self):
        cid, _ = self.s.submit_report(12.9, 80.1, 8, "+919800000017", "road_crash")
        _ready(self.s, cid)
        for act in ("accept", "en_route", "arrived"):
            self.s.act(cid, "responder", "SIM-07", act)
        self.s.act(cid, "operator", "op", "send_summary", facility="ED-1")
        self.clk.t += 301
        self.s.check_timeouts()
        flags1 = [e for e in self.s.events(cid) if e["action"] == "flag_ack_overdue"]
        self.assertEqual(len(flags1), 1)
        # Send second summary to ED-2 -> must receive its own overdue flag!
        self.s.act(cid, "operator", "op", "send_summary", facility="ED-2", reason="ED-1 did not acknowledge")
        self.clk.t += 301
        self.s.check_timeouts()
        flags2 = [e for e in self.s.events(cid) if e["action"] == "flag_ack_overdue"]
        self.assertEqual(len(flags2), 2)

    def test_trivial_note_does_not_count_as_exception_followup(self):
        cid, _ = self.s.submit_report(12.9, 80.1, 8, "+919800000018", "road_crash")
        _ready(self.s, cid)
        self.clk.t += 181
        self.s.check_timeouts()
        # Only add a trivial note
        self.s.act(cid, "operator", "op", "note", reason="looking at this later")
        m = self.s.metrics()
        self.assertEqual(m["exceptions_followed_up"], "0/1")
        self.assertEqual(m["exception_notes_only"], 1)
        # Now escalate substantively
        self.s.act(cid, "operator", "op", "escalate", reason="contacted fallback")
        m2 = self.s.metrics()
        self.assertEqual(m2["exceptions_followed_up"], "1/1")
        self.assertEqual(m2["exception_notes_only"], 0)

    def test_export_and_facility_privacy_redaction(self):
        cid, tok = self.s.submit_report(
            12.9, 80.1, 8, "+919800000019", "road_crash",
            context="Call me at +91 98765 43210 or mail test@example.com",
        )
        raw_export = self.s.export()
        self.assertNotIn(tok, raw_export)
        self.assertNotIn("witness_token", raw_export)
        self.assertNotIn("+919800000019", raw_export)
        self.assertNotIn("98765 43210", raw_export)
        self.assertNotIn("test@example.com", raw_export)

        _ready(self.s, cid)
        for act in ("accept", "en_route"):
            self.s.act(cid, "responder", "SIM-07", act)
        self.s.act(cid, "operator", "op", "send_summary", facility="ED")
        view = self.s.facility_view("ED")[0]
        self.assertNotIn("callback", view)
        self.assertNotIn("98765 43210", view["context"])
        self.assertNotIn("test@example.com", view["context"])
        self.assertIn("[redacted-phone]", view["context"])
        self.assertIn("[redacted-email]", view["context"])

    def test_audit_events_immutable_and_ids_never_reused(self):
        cid1, _ = self.s.submit_report(12.9, 80.1, 8, "+919800000020", "road_crash")
        # Attempt to tamper with audit log must fail via SQLite trigger
        with self.assertRaises(sqlite3.IntegrityError):
            self.s.db.execute("UPDATE events SET reason='tampered' WHERE case_id=?", (cid1,))
        with self.assertRaises(sqlite3.IntegrityError):
            self.s.db.execute("DELETE FROM events WHERE case_id=?", (cid1,))
        # Delete case row directly -> next generated ID must NOT reuse cid1
        self.s.db.execute("DELETE FROM cases WHERE id=?", (cid1,))
        cid2, _ = self.s.submit_report(12.9, 80.1, 8, "+919800000021", "road_crash")
        self.assertNotEqual(cid1, cid2)

    def test_indexed_duplicate_detection_matches_exact_haversine(self):
        # Insert 100 cases (some clustered, some far away, some outside 15 min window)
        cids = []
        for i in range(100):
            lat = 12.9 + (0.0005 * (i % 8)) + (0.5 if i > 60 else 0.0)
            lon = 80.1 + (0.0005 * (i % 6))
            phone = f"+91980001{i:04d}"
            self.clk.t = 1_000_000.0 + (i * 30 if i < 50 else 2000 + i * 30)
            cid, _ = self.s.submit_report(lat, lon, 8, phone, "road_crash")
            cids.append(cid)

        target = cids[0]
        c = self.s.get(target)
        indexed = set(self.s.possible_duplicates(target))
        brute = {
            o["id"] for o in self.s.all_cases()
            if o["id"] != target
            and o["state"] not in ("CLOSED", "CANCELLED")
            and abs(o["created"] - c["created"]) <= 900
            and haversine_m(c["lat"], c["lon"], o["lat"], o["lon"]) <= 300
        }
        self.assertEqual(indexed, brute)


class RemediationHttpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig_store = server.store
        cls.test_store = Store()
        cls.test_store.provision_account("op-02", "operator", "Operator 02", "test-op-pass-123")
        cls.test_store.provision_account("resp-sim-07", "responder", "SIM-07", "test-sim07-pass-123")
        cls.test_store.provision_account("resp-sim-03", "responder", "SIM-03", "test-sim03-pass-123")
        cls.test_store.provision_account("fac-city", "facility", "City Hospital ED (simulated)", "test-faccity-pass-123")
        cls.test_store.provision_account("fac-north", "facility", "North Trauma Centre (simulated)", "test-facnorth-pass-123")
        server.store = cls.test_store
        server.limiter.reset()
        server.sessions.reset()
        server.idempotency.reset()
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
        server.idempotency.reset()

    def setUp(self):
        server.limiter.reset()
        server.idempotency.reset()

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

    def test_no_hardcoded_tokens_in_frontend(self):
        js = Path("static/app.js").read_text(encoding="utf-8")
        html = Path("static/index.html").read_text(encoding="utf-8")
        for forbidden in ("op-demo", "resp-07", "resp-03", "fac-city", "fac-north"):
            self.assertNotIn(forbidden, js)
            self.assertNotIn(forbidden, html)

    def test_cookie_login_csrf_logout_and_expiry(self):
        # Login succeeds with HttpOnly SameSite=Strict cookie
        st, hdrs, data = self._req("POST", "/api/auth/login", body={
            "role": "operator", "actor": "Operator 02", "passcode": "test-op-pass-123",
        })
        self.assertEqual(st, 200)
        cookie = hdrs["set-cookie"]
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        sess_cookie = cookie.split(";", 1)[0]
        csrf = json.loads(data)["csrf_token"]

        # GET /api/cases works with cookie
        st, _, _ = self._req("GET", "/api/cases", headers={"Cookie": sess_cookie})
        self.assertEqual(st, 200)

        # POST without CSRF token rejected (403)
        st, _, _ = self._req("POST", "/api/demo/seed", body={}, headers={"Cookie": sess_cookie})
        self.assertEqual(st, 403)

        # Cross-origin POST rejected (403)
        st, _, _ = self._req("POST", "/api/demo/seed", body={}, headers={
            "Cookie": sess_cookie, "X-CSRF-Token": csrf, "Origin": "https://evil.example",
        })
        self.assertEqual(st, 403)

        # POST with valid CSRF token succeeds
        st, _, _ = self._req("POST", "/api/demo/seed", body={}, headers={
            "Cookie": sess_cookie, "X-CSRF-Token": csrf,
        })
        self.assertEqual(st, 200)

        # Logout revokes session
        st, _, _ = self._req("POST", "/api/auth/logout", body={}, headers={
            "Cookie": sess_cookie, "X-CSRF-Token": csrf,
        })
        self.assertEqual(st, 200)
        st, _, _ = self._req("GET", "/api/cases", headers={"Cookie": sess_cookie})
        self.assertEqual(st, 401)

        # Expired session rejected
        exp_sess = server.issue_session("operator", "Operator 02", ttl_s=-1)
        st, _, _ = self._req("GET", "/api/cases", headers={"Authorization": f"Bearer {exp_sess['token']}"})
        self.assertEqual(st, 401)

    def test_idempotency_key_and_http_hardening(self):
        # Idempotent submit creates only one case
        hdrs = {"Idempotency-Key": "idem-unique-1"}
        body = {"lat": 12.9, "lon": 80.1, "accuracy_m": 5, "callback": "+919800000091", "incident_type": "road_crash"}
        s1, _, d1 = self._req("POST", "/api/reports", body=body, headers=hdrs)
        s2, _, d2 = self._req("POST", "/api/reports", body=body, headers=hdrs)
        self.assertEqual((s1, s2), (201, 201))
        self.assertEqual(json.loads(d1)["id"], json.loads(d2)["id"])

        # Unexpected field rejected (400)
        st, _, _ = self._req("POST", "/api/reports", body={**body, "is_admin": True})
        self.assertEqual(st, 400)

        # Excessive JSON nesting rejected (400)
        nested = '{"a":' * 20 + '1' + '}' * 20
        st, _, _ = self._req("POST", "/api/reports", body=nested, headers={"Content-Type": "application/json"})
        self.assertEqual(st, 400)

        # Wrong Content-Type rejected (415)
        st, _, _ = self._req("POST", "/api/reports", body="lat=1", headers={"Content-Type": "text/plain"})
        self.assertEqual(st, 415)

        # Redacted export endpoint hides witness_token and raw callback
        op = server.issue_session("operator", "Operator 02")
        st, _, data = self._req("GET", "/api/export?limit=10", headers={"Authorization": f"Bearer {op['token']}"})
        self.assertEqual(st, 200)
        txt = data.decode("utf-8")
        self.assertNotIn("witness_token", txt)
        self.assertNotIn("+919800000091", txt)

    def test_release_archive_hygiene(self):
        build_release.main()
        archive = Path("dist/resqnet-release.zip")
        self.assertTrue(archive.is_file())
        with zipfile.ZipFile(archive, "r") as zf:
            names = zf.namelist()
            self.assertIn("resqnet-poc/server.py", names)
            self.assertIn("resqnet-poc/static/app.js", names)
            for name in names:
                self.assertNotIn("/.git/", name)
                self.assertNotIn("__pycache__", name)
                self.assertFalse(name.endswith(".pyc"))


if __name__ == "__main__":
    unittest.main()
