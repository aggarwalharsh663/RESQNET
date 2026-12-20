"""Tests for real authenticated operator ownership, reassignment, and legacy migration."""
import json
import sqlite3
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib import error as urlerr
from urllib import request as urlreq

import server
from resqnet.core import ForbiddenError, NotFoundError, RuleError, Store

REPO_ROOT = Path(__file__).resolve().parent.parent


def _req(base, method, path, body=None, cookie=None, csrf=None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    if cookie:
        headers["Cookie"] = cookie
    if csrf:
        headers["X-CSRF-Token"] = csrf
    req = urlreq.Request(base + path, data=data, headers=headers, method=method)
    try:
        with urlreq.urlopen(req, timeout=5) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, (json.loads(raw) if raw else {}), resp.headers.get("Set-Cookie", "")
    except urlerr.HTTPError as e:
        with e:
            raw = e.read().decode("utf-8")
            return e.code, (json.loads(raw) if raw else {}), e.headers.get("Set-Cookie", "")


class OperatorOwnershipTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.tmp.name) / "ownership.db")
        self.store = Store(self.db_path)
        self.sessions = server.SessionStore()

        self.store.provision_account("op-01", "operator", "Operator 01", "Op01PassStrong!2026")
        self.store.provision_account("op-02", "operator", "Operator 02", "Op02PassStrong!2026")
        self.store.provision_account("resp-sim-07", "responder", "SIM-07", "Sim07PassStrong!2026")

        self.orig_store = server.store
        self.orig_sessions = server.sessions
        server.store = self.store
        server.sessions = self.sessions
        server.limiter.reset()

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"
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
        st, data, sc = _req(self.base, "POST", "/api/auth/login", {"actor": actor, "passcode": passcode})
        self.assertEqual(st, 200, msg=data)
        return data, sc.split(";", 1)[0]

    def test_operator_01_and_02_create_and_claim_with_real_identity(self):
        op1, c1 = self._login("Operator 01", "Op01PassStrong!2026")
        op2, c2 = self._login("Operator 02", "Op02PassStrong!2026")

        report_base = {
            "lat": 12.9165, "lon": 80.1006, "accuracy_m": 10,
            "incident_type": "road_crash", "landmark": "ORR test",
        }
        # Operator 01 creates case
        st, r1, _ = _req(self.base, "POST", "/api/reports", {**report_base, "callback": "+919800000021"}, cookie=c1, csrf=op1["csrf_token"])
        self.assertEqual(st, 201, msg=r1)
        case1 = self.store.get(r1["id"])
        self.assertEqual(case1["owner"], "Operator 01")
        self.assertEqual(case1["owner_account_id"], "op-01")

        # Operator 02 creates case
        st, r2, _ = _req(self.base, "POST", "/api/reports", {**report_base, "callback": "+919800000022"}, cookie=c2, csrf=op2["csrf_token"])
        self.assertEqual(st, 201, msg=r2)
        case2 = self.store.get(r2["id"])
        self.assertEqual(case2["owner"], "Operator 02")
        self.assertEqual(case2["owner_account_id"], "op-02")

        # Anonymous witness submission starts unassigned
        st, r3, _ = _req(self.base, "POST", "/api/reports", {**report_base, "callback": "+919800000023"})
        self.assertEqual(st, 201, msg=r3)
        self.assertEqual(self.store.get(r3["id"])["owner"], "unassigned")
        self.assertEqual(self.store.get(r3["id"])["owner_account_id"], "")

        # API reflects real owners
        st, listing, _ = _req(self.base, "GET", "/api/cases", cookie=c1)
        self.assertEqual(st, 200)
        by_id = {x["id"]: x for x in listing["items"]}
        self.assertEqual(by_id[r1["id"]]["owner"], "Operator 01")
        self.assertEqual(by_id[r1["id"]]["owner_account_id"], "op-01")
        self.assertEqual(by_id[r2["id"]]["owner"], "Operator 02")
        self.assertEqual(by_id[r2["id"]]["owner_account_id"], "op-02")

        # Spoofing attempt rejected
        st, _, _ = _req(
            self.base, "POST", "/api/reports",
            {**report_base, "callback": "+919800000024", "owner": "Operator 02"},
            cookie=c1, csrf=op1["csrf_token"],
        )
        self.assertEqual(st, 400)
        st, _, _ = _req(
            self.base, "POST", f"/api/cases/{r1['id']}/actions",
            {"action": "start_review", "actor": "Operator 02"},
            cookie=c1, csrf=op1["csrf_token"],
        )
        self.assertEqual(st, 400)

    def test_reassign_owner_authorization_audit_and_persistence(self):
        op1, c1 = self._login("Operator 01", "Op01PassStrong!2026")
        resp, cr = self._login("SIM-07", "Sim07PassStrong!2026")

        cid, _ = self.store.submit_report(12.9165, 80.1006, 10, "+919800000031", "road_crash")
        st, rev, _ = _req(self.base, "POST", f"/api/cases/{cid}/actions", {"action": "start_review"}, cookie=c1, csrf=op1["csrf_token"])
        self.assertEqual(st, 200)
        self.assertEqual(rev["owner"], "Operator 01")
        self.assertEqual(rev["owner_account_id"], "op-01")

        # Responder cannot reassign ownership
        st, _, _ = _req(
            self.base, "POST", f"/api/cases/{cid}/actions",
            {"action": "reassign_owner", "target": "op-02", "reason": "spoof"},
            cookie=cr, csrf=resp["csrf_token"],
        )
        self.assertEqual(st, 403)

        # Missing reason rejected
        st, _, _ = _req(
            self.base, "POST", f"/api/cases/{cid}/actions",
            {"action": "reassign_owner", "target": "op-02"},
            cookie=c1, csrf=op1["csrf_token"],
        )
        self.assertEqual(st, 400)

        # Authorized reassignment with reason succeeds
        st, reassigned, _ = _req(
            self.base, "POST", f"/api/cases/{cid}/actions",
            {"action": "reassign_owner", "target": "op-02", "reason": "shift handover"},
            cookie=c1, csrf=op1["csrf_token"],
        )
        self.assertEqual(st, 200, msg=reassigned)
        self.assertEqual(reassigned["owner"], "Operator 02")
        self.assertEqual(reassigned["owner_account_id"], "op-02")

        # Audit event preserves transition history
        evs = self.store.events(cid)
        self.assertTrue(any(e["action"] == "reassign_owner" and "Operator 01 -> Operator 02" in e["reason"] for e in evs))

        # Reopen persistent DB and verify ownership persisted
        reopened = Store(self.db_path)
        try:
            persisted = reopened.get(cid)
            self.assertEqual(persisted["owner"], "Operator 02")
            self.assertEqual(persisted["owner_account_id"], "op-02")
        finally:
            reopened.close()

    def test_legacy_generic_operator_migration_and_unknown_owner(self):
        legacy_path = str(Path(self.tmp.name) / "legacy.db")
        con = sqlite3.connect(legacy_path)
        con.executescript(
            """
            CREATE TABLE cases (
              id TEXT PRIMARY KEY, created REAL, state TEXT, owner TEXT,
              lat REAL, lon REAL, accuracy_m REAL, landmark TEXT, callback TEXT,
              incident_type TEXT, context TEXT, media_consent INTEGER, witness_token TEXT,
              callback_verified INTEGER DEFAULT 0, location_confirmed INTEGER DEFAULT 0,
              duplicates_checked INTEGER DEFAULT 0, responder TEXT, facility TEXT,
              task_sent REAL, summary_sent REAL, last_update REAL, merged_into TEXT,
              escalated INTEGER DEFAULT 0
            );
            CREATE TABLE events (
              seq INTEGER PRIMARY KEY AUTOINCREMENT, case_id TEXT, ts REAL,
              role TEXT, actor TEXT, action TEXT, from_state TEXT, to_state TEXT, reason TEXT
            );
            INSERT INTO cases(id,created,state,owner,lat,lon,accuracy_m,landmark,callback,incident_type,context,media_consent,witness_token,last_update)
              VALUES('RQ-1001', 1000.0, 'UNDER_REVIEW', 'operator', 12.9, 80.1, 10, 'L1', '+919800000041', 'road_crash', '', 0, 'tok1', 1000.0);
            INSERT INTO cases(id,created,state,owner,lat,lon,accuracy_m,landmark,callback,incident_type,context,media_consent,witness_token,last_update)
              VALUES('RQ-1002', 1001.0, 'RECEIVED', 'operator', 12.9, 80.1, 10, 'L2', '+919800000042', 'road_crash', '', 0, 'tok2', 1001.0);
            INSERT INTO events(case_id,ts,role,actor,action,from_state,to_state,reason)
              VALUES('RQ-1001', 1002.0, 'operator', 'Operator 01', 'start_review', 'RECEIVED', 'UNDER_REVIEW', '');
            """
        )
        con.commit()
        con.close()

        migrated = Store(legacy_path)
        try:
            # RQ-1001 resolves from audit event without rewriting audit history
            c1 = migrated.get("RQ-1001")
            self.assertEqual(c1["owner"], "Operator 01")
            # RQ-1002 has no identifiable operator event -> explicitly marked legacy_unknown
            c2 = migrated.get("RQ-1002")
            self.assertEqual(c2["owner"], "legacy_unknown")
            self.assertEqual(c2["owner_account_id"], "")
        finally:
            migrated.close()

    def test_frontend_has_no_hardcoded_operator_names(self):
        js = (REPO_ROOT / "static" / "app.js").read_text(encoding="utf-8")
        self.assertNotIn("Operator 01", js)
        self.assertNotIn("Operator 02", js)


if __name__ == "__main__":
    unittest.main()
