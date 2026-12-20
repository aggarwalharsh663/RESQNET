"""Integration tests enforcing must_change_password across backend, sessions, and persistent DB."""
import json
import os
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib import error as urlerr
from urllib import request as urlreq

import server
from resqnet.core import Store


def _req(base, method, path, body=None, token=None, cookie=None, csrf=None):
    data = None
    headers = {}
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if cookie:
        headers["Cookie"] = cookie
    if csrf:
        headers["X-CSRF-Token"] = csrf
    req = urlreq.Request(base + path, data=data, headers=headers, method=method)
    try:
        with urlreq.urlopen(req, timeout=5) as resp:
            raw = resp.read().decode("utf-8")
            set_cookie = resp.headers.get("Set-Cookie", "")
            return resp.status, (json.loads(raw) if raw else {}), set_cookie
    except urlerr.HTTPError as e:
        with e:
            raw = e.read().decode("utf-8")
            return e.code, (json.loads(raw) if raw else {}), e.headers.get("Set-Cookie", "")


class MustChangePasswordTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.tmp.name) / "mcp_test.db")
        self.store = Store(self.db_path)
        self.sessions = server.SessionStore()

        # Provision accounts with distinct credentials and flags
        self.store.provision_account("op-01", "operator", "Operator 01", "TempOpPass!2026", must_change_password=True)
        self.store.provision_account("op-02", "operator", "Operator 02", "NormalOpPass!2026", must_change_password=False)
        self.store.provision_account("resp-sim-07", "responder", "SIM-07", "TempSimPass!2026", must_change_password=True)
        self.store.provision_account("fac-city", "facility", "City Hospital ED (simulated)", "TempFacPass!2026", must_change_password=True)

        # Seed one case so /api/cases/<id> and /actions have a real target
        self.cid, _ = self.store.submit_report(
            12.9165, 80.1006, 10, "+919800000021", "road_crash", "Test landmark", "Synthetic crash"
        )

        self.orig_store = server.store
        self.orig_sessions = server.sessions
        server.store = self.store
        server.sessions = self.sessions

        # Reset rate limiter buckets between tests
        server.limiter.reset()

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        self.port = self.httpd.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        server.store = self.orig_store
        server.sessions = self.orig_sessions
        self.store.close()
        self.tmp.cleanup()

    def _login(self, actor, passcode):
        status, data, set_cookie = _req(self.base, "POST", "/api/auth/login", {"actor": actor, "passcode": passcode})
        self.assertEqual(status, 200, msg=data)
        cookie_pair = set_cookie.split(";", 1)[0]
        return data, cookie_pair

    def _assert_pw_change_required(self, status, data):
        self.assertEqual(status, 403, msg=f"Expected 403, got {status}: {data}")
        self.assertEqual(data.get("code"), "password_change_required")
        self.assertTrue(data.get("must_change_password"))

    def test_operator_blocked_on_all_protected_endpoints_until_change(self):
        data, cookie = self._login("Operator 01", "TempOpPass!2026")
        self.assertTrue(data["must_change_password"])
        csrf = data["csrf_token"]

        # Supporting auth endpoints remain accessible
        st, sess_data, _ = _req(self.base, "GET", "/api/auth/session", cookie=cookie)
        self.assertEqual(st, 200)
        self.assertTrue(sess_data["must_change_password"])

        # Every operator endpoint is blocked server-side (direct API call, cookie + CSRF)
        for path in (
            "/api/cases",
            f"/api/cases/{self.cid}/events",
            "/api/metrics",
            "/api/audit",
            "/api/export",
        ):
            st, body, _ = _req(self.base, "GET", path, cookie=cookie)
            self._assert_pw_change_required(st, body)

        st, body, _ = _req(self.base, "POST", "/api/demo/seed", {}, cookie=cookie, csrf=csrf)
        self._assert_pw_change_required(st, body)

        st, body, _ = _req(
            self.base, "POST", f"/api/cases/{self.cid}/actions",
            {"action": "start_review"}, cookie=cookie, csrf=csrf,
        )
        self._assert_pw_change_required(st, body)

    def test_responder_and_facility_blocked_via_direct_api(self):
        r_data, r_cookie = self._login("SIM-07", "TempSimPass!2026")
        self.assertTrue(r_data["must_change_password"])
        st, body, _ = _req(self.base, "GET", "/api/tasks", cookie=r_cookie)
        self._assert_pw_change_required(st, body)
        st, body, _ = _req(
            self.base, "POST", f"/api/cases/{self.cid}/actions",
            {"action": "accept"}, cookie=r_cookie, csrf=r_data["csrf_token"],
        )
        self._assert_pw_change_required(st, body)

        f_data, f_cookie = self._login("City Hospital ED (simulated)", "TempFacPass!2026")
        self.assertTrue(f_data["must_change_password"])
        st, body, _ = _req(self.base, "GET", "/api/handoffs", cookie=f_cookie)
        self._assert_pw_change_required(st, body)
        st, body, _ = _req(
            self.base, "POST", f"/api/cases/{self.cid}/actions",
            {"action": "acknowledge"}, cookie=f_cookie, csrf=f_data["csrf_token"],
        )
        self._assert_pw_change_required(st, body)

    def test_failed_change_and_role_tampering_preserve_restriction(self):
        data, cookie = self._login("Operator 01", "TempOpPass!2026")
        csrf = data["csrf_token"]

        # Wrong current password
        st, _, _ = _req(
            self.base, "POST", "/api/auth/change-password",
            {"current_password": "WrongPassword!2026", "new_password": "NewStrongPass!2026"},
            cookie=cookie, csrf=csrf,
        )
        self.assertEqual(st, 403)

        # Weak new password
        st, _, _ = _req(
            self.base, "POST", "/api/auth/change-password",
            {"current_password": "TempOpPass!2026", "new_password": "123"},
            cookie=cookie, csrf=csrf,
        )
        self.assertEqual(st, 400)

        # Attempt to tamper with role / account_id / actor
        for bad_extra in ({"role": "admin"}, {"account_id": "op-02"}, {"actor": "Operator 02"}):
            payload = {"current_password": "TempOpPass!2026", "new_password": "NewStrongPass!2026", **bad_extra}
            st, _, _ = _req(self.base, "POST", "/api/auth/change-password", payload, cookie=cookie, csrf=csrf)
            self.assertEqual(st, 400)

        # Restriction is still enforced
        st, body, _ = _req(self.base, "GET", "/api/cases", cookie=cookie)
        self._assert_pw_change_required(st, body)
        self.assertTrue(self.store.get_account("op-01")["must_change_password"])

    def test_successful_change_unlocks_access_revokes_other_sessions_and_persists(self):
        # Two active sessions for op-01
        d1, cookie1 = self._login("Operator 01", "TempOpPass!2026")
        d2, cookie2 = self._login("Operator 01", "TempOpPass!2026")

        st, chg, new_set_cookie = _req(
            self.base, "POST", "/api/auth/change-password",
            {"current_password": "TempOpPass!2026", "new_password": "NewStrongOpPass!2026"},
            cookie=cookie1, csrf=d1["csrf_token"],
        )
        self.assertEqual(st, 200, msg=chg)
        self.assertTrue(chg["ok"])
        self.assertFalse(chg["must_change_password"])
        self.assertEqual(chg["account_id"], "op-01")
        self.assertEqual(chg["role"], "operator")
        new_cookie = new_set_cookie.split(";", 1)[0]

        # Previous sessions (cookie1 and cookie2) are revoked
        st, _, _ = _req(self.base, "GET", "/api/auth/session", cookie=cookie1)
        self.assertEqual(st, 401)
        st, _, _ = _req(self.base, "GET", "/api/auth/session", cookie=cookie2)
        self.assertEqual(st, 401)

        # New session accesses protected endpoints normally
        st, cases, _ = _req(self.base, "GET", "/api/cases", cookie=new_cookie)
        self.assertEqual(st, 200, msg=cases)

        # Old password rejected, new password accepted
        st, _, _ = _req(self.base, "POST", "/api/auth/login", {"actor": "Operator 01", "passcode": "TempOpPass!2026"})
        self.assertEqual(st, 401)
        relogin, _ = self._login("Operator 01", "NewStrongOpPass!2026")
        self.assertFalse(relogin["must_change_password"])

        # Persistent DB check (simulating restart)
        reopened = Store(self.db_path)
        try:
            acct = reopened.get_account("op-01")
            self.assertFalse(acct["must_change_password"])
            self.assertTrue(reopened.account_password_matches("op-01", "NewStrongOpPass!2026"))
        finally:
            reopened.close()

    def test_flag_false_account_works_and_out_of_band_flag_applies_immediately(self):
        d, cookie = self._login("Operator 02", "NormalOpPass!2026")
        self.assertFalse(d["must_change_password"])
        st, _, _ = _req(self.base, "GET", "/api/cases", cookie=cookie)
        self.assertEqual(st, 200)

        # Out-of-band admin sets must_change_password=1 in SQLite
        with self.store.lock:
            with self.store._tx():
                self.store.db.execute("UPDATE accounts SET must_change_password=1 WHERE account_id=?", ("op-02",))

        # Existing active session is blocked on the very next request
        st, body, _ = _req(self.base, "GET", "/api/cases", cookie=cookie)
        self._assert_pw_change_required(st, body)

        # logout-all remains permitted
        st, out, _ = _req(self.base, "POST", "/api/auth/logout-all", {}, cookie=cookie, csrf=d["csrf_token"])
        self.assertEqual(st, 200)
        self.assertTrue(out["ok"])


if __name__ == "__main__":
    unittest.main()
