"""Regression tests for Prompt 1: individual per-account authentication & anti-impersonation."""
import http.client
import json
import threading
import unittest
from http.server import ThreadingHTTPServer

import server
from resqnet.core import Store, RuleError, hash_password, verify_password


class FakeClock:
    def __init__(self, start=1_000_000.0):
        self.t = start

    def __call__(self):
        return self.t


class IndividualAccountAuthTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.clk = FakeClock()
        cls._orig_store = server.store
        cls.test_store = Store(clock=cls.clk)
        cls.test_store.provision_account("op-02", "operator", "Operator 02", "Op02!UniquePass99")
        cls.test_store.provision_account("resp-sim-07", "responder", "SIM-07", "Sim07!UniquePass99")
        cls.test_store.provision_account("resp-sim-03", "responder", "SIM-03", "Sim03!UniquePass99")
        cls.test_store.provision_account("fac-city", "facility", "City Hospital ED (simulated)", "FacCity!Unique99")
        cls.test_store.provision_account("fac-north", "facility", "North Trauma Centre (simulated)", "FacNorth!Unique99")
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
        server.sessions.reset()
        # Reset lockouts cleanly between tests
        with self.test_store.lock:
            self.test_store.db.execute("UPDATE accounts SET failed_attempts=0, locked_until=0")
        self.test_store.provision_account("resp-sim-07", "responder", "SIM-07", "Sim07!UniquePass99", overwrite_password=True)

    def _req(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        hdrs = dict(headers or {})
        payload = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=payload, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        res_headers = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        return resp.status, res_headers, data

    def _login(self, actor, passcode, role=None):
        body = {"actor": actor, "passcode": passcode}
        if role is not None:
            body["role"] = role
        return self._req("POST", "/api/auth/login", body=body)

    def test_password_hashing_uses_salted_pbkdf2(self):
        h1 = hash_password("MyStrongPass123!")
        h2 = hash_password("MyStrongPass123!")
        self.assertTrue(h1.startswith("pbkdf2_sha256$"))
        self.assertNotEqual(h1, h2)  # unique per-account salt
        self.assertTrue(verify_password("MyStrongPass123!", h1))
        self.assertFalse(verify_password("WrongPass!", h1))

    def test_sim07_cannot_authenticate_as_sim03_and_vice_versa(self):
        st, _, data = self._login("SIM-03", "Sim07!UniquePass99")
        self.assertEqual(st, 401)
        self.assertEqual(json.loads(data)["error"], "Invalid credentials")

        st, _, data = self._login("SIM-07", "Sim03!UniquePass99")
        self.assertEqual(st, 401)
        self.assertEqual(json.loads(data)["error"], "Invalid credentials")

        # Valid individual logins succeed and bind exact account_id
        st, _, d7 = self._login("SIM-07", "Sim07!UniquePass99")
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(d7)["account_id"], "resp-sim-07")
        self.assertEqual(json.loads(d7)["actor"], "SIM-07")

    def test_facility_cannot_impersonate_other_facility(self):
        st, _, data = self._login("North Trauma Centre (simulated)", "FacCity!Unique99")
        self.assertEqual(st, 401)
        self.assertEqual(json.loads(data)["error"], "Invalid credentials")

        st, _, data = self._login("City Hospital ED (simulated)", "FacNorth!Unique99")
        self.assertEqual(st, 401)
        self.assertEqual(json.loads(data)["error"], "Invalid credentials")

    def test_changing_role_or_actor_in_request_cannot_escalate(self):
        # Claiming role=operator with SIM-07 credentials fails with generic 401
        st, _, data = self._login("SIM-07", "Sim07!UniquePass99", role="operator")
        self.assertEqual(st, 401)
        self.assertEqual(json.loads(data)["error"], "Invalid credentials")

        # Valid SIM-07 session cannot inject actor/role/account_id in action requests
        st, hdrs, _ = self._login("SIM-07", "Sim07!UniquePass99")
        self.assertEqual(st, 200)
        cookie = hdrs["set-cookie"].split(";", 1)[0]
        # Submit a case assigned to SIM-03 via store directly
        cid, _ = self.test_store.submit_report(12.9, 80.1, 8, "+919800000051", "road_crash")
        for a in ("start_review", "verify_callback", "confirm_location", "check_duplicates", "approve"):
            self.test_store.act(cid, "operator", "Operator 02", a)
        self.test_store.act(cid, "operator", "Operator 02", "send_task", responder="SIM-03")

        # Attempt to impersonate SIM-03 via extra body field
        st, _, _ = self._req(
            "POST", f"/api/cases/{cid}/actions",
            body={"action": "accept", "actor": "SIM-03"},
            headers={"Cookie": cookie, "X-CSRF-Token": "ignored"},
        )
        self.assertIn(st, (400, 403))

        # Session identity remains strictly SIM-07 -> cannot view or accept SIM-03's task
        st, _, data = self._req("GET", "/api/tasks", headers={"Cookie": cookie})
        self.assertEqual(st, 200)
        self.assertTrue(all(t["id"] != cid for t in json.loads(data)["items"]))

    def test_no_account_enumeration_on_unknown_actor(self):
        st1, _, d1 = self._login("UNKNOWN-USER-99", "SomePass12345")
        st2, _, d2 = self._login("SIM-07", "WrongPass12345")
        self.assertEqual(st1, 401)
        self.assertEqual(st2, 401)
        self.assertEqual(json.loads(d1)["error"], json.loads(d2)["error"])

    def test_account_lockout_after_repeated_failures(self):
        for _ in range(5):
            st, _, _ = self._login("SIM-07", "WrongPassword123")
            self.assertEqual(st, 401)
        # Even the real password is rejected during lockout window
        st, _, data = self._login("SIM-07", "Sim07!UniquePass99")
        self.assertEqual(st, 401)
        self.assertEqual(json.loads(data)["error"], "Invalid credentials")
        # Advance clock past lockout window -> login works again
        self.clk.t += 301
        st, _, _ = self._login("SIM-07", "Sim07!UniquePass99")
        self.assertEqual(st, 200)

    def test_change_password_and_logout_all_revoke_sessions(self):
        # Two concurrent sessions for SIM-07
        st1, h1, d1 = self._login("SIM-07", "Sim07!UniquePass99")
        st2, h2, d2 = self._login("SIM-07", "Sim07!UniquePass99")
        self.assertEqual((st1, st2), (200, 200))
        c1, csrf1 = h1["set-cookie"].split(";", 1)[0], json.loads(d1)["csrf_token"]
        c2 = h2["set-cookie"].split(";", 1)[0]

        # Session for SIM-03 must stay untouched!
        st3, h3, _ = self._login("SIM-03", "Sim03!UniquePass99")
        self.assertEqual(st3, 200)
        c3 = h3["set-cookie"].split(";", 1)[0]

        # Reject short new password
        st, _, _ = self._req(
            "POST", "/api/auth/change-password",
            body={"current_password": "Sim07!UniquePass99", "new_password": "short"},
            headers={"Cookie": c1, "X-CSRF-Token": csrf1},
        )
        self.assertEqual(st, 400)

        # Rotate password -> revokes BOTH old sessions for SIM-07 and returns a fresh one
        st, h_new, _ = self._req(
            "POST", "/api/auth/change-password",
            body={"current_password": "Sim07!UniquePass99", "new_password": "Sim07!RotatedPass2026"},
            headers={"Cookie": c1, "X-CSRF-Token": csrf1},
        )
        self.assertEqual(st, 200)
        c_new = h_new["set-cookie"].split(";", 1)[0]

        self.assertEqual(self._req("GET", "/api/tasks", headers={"Cookie": c1})[0], 401)
        self.assertEqual(self._req("GET", "/api/tasks", headers={"Cookie": c2})[0], 401)
        self.assertEqual(self._req("GET", "/api/tasks", headers={"Cookie": c_new})[0], 200)
        self.assertEqual(self._req("GET", "/api/tasks", headers={"Cookie": c3})[0], 200)

        # logout-all revokes SIM-07's fresh session, leaves SIM-03 alive
        csrf_new = json.loads(self._req("GET", "/api/auth/session", headers={"Cookie": c_new})[2])["csrf_token"]
        st, _, _ = self._req("POST", "/api/auth/logout-all", body={}, headers={"Cookie": c_new, "X-CSRF-Token": csrf_new})
        self.assertEqual(st, 200)
        self.assertEqual(self._req("GET", "/api/tasks", headers={"Cookie": c_new})[0], 401)
        self.assertEqual(self._req("GET", "/api/tasks", headers={"Cookie": c3})[0], 200)


if __name__ == "__main__":
    unittest.main()
