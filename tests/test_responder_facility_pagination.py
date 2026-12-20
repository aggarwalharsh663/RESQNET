"""Backend + frontend contract tests for responder and facility pagination (>50 records)."""
import json
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib import error as urlerr
from urllib import request as urlreq

import server
from resqnet.core import Store

REPO_ROOT = Path(__file__).resolve().parent.parent


def _get(base, path, cookie):
    req = urlreq.Request(base + path, headers={"Cookie": cookie})
    try:
        with urlreq.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read().decode("utf-8"))
    except urlerr.HTTPError as e:
        with e:
            return e.code, json.loads(e.read().decode("utf-8"))


class ResponderFacilityPaginationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(str(Path(self.tmp.name) / "pg.db"))
        self.store.provision_account("resp-sim-07", "responder", "SIM-07", "Sim07StrongPass!2026")
        self.store.provision_account("fac-city", "facility", "City Hospital ED (simulated)", "FacCityStrong!2026")

        # Insert 65 synthetic cases assigned to SIM-07 and City Hospital ED (simulated)
        with self.store.lock:
            with self.store._tx():
                for i in range(65):
                    cid = f"RQ-{2000 + i}"
                    ts = 1000.0 + i
                    self.store.db.execute(
                        "INSERT INTO cases("
                        "id,created,state,owner,owner_account_id,version,lat,lon,accuracy_m,landmark,"
                        "callback,incident_type,context,media_consent,witness_token,responder,facility,"
                        "summary_sent,last_update)"
                        " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (cid, ts, "ARRIVED", "Operator 01", "op-01", 1, 12.9, 80.1, 10, f"L-{i}",
                         "+919800000099", "road_crash", "", 0, f"sha256:dummy{i}",
                         "SIM-07", "City Hospital ED (simulated)", ts, ts),
                    )

        self.orig_store = server.store
        self.orig_sessions = server.sessions
        server.store = self.store
        server.sessions = server.SessionStore(store_ref=self.store)
        server.limiter.reset()

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.t = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.t.start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        server.store = self.orig_store
        server.sessions = self.orig_sessions
        self.store.close()
        self.tmp.cleanup()

    def _login(self, actor, passcode):
        req = urlreq.Request(
            f"{self.base}/api/auth/login",
            data=json.dumps({"actor": actor, "passcode": passcode}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urlreq.urlopen(req, timeout=5) as r:
            return r.headers.get("Set-Cookie", "").split(";", 1)[0]

    def test_responder_and_facility_paginate_all_65_records_without_gaps_or_dups(self):
        rc = self._login("SIM-07", "Sim07StrongPass!2026")
        fc = self._login("City Hospital ED (simulated)", "FacCityStrong!2026")

        for path, cookie in (("/api/tasks", rc), ("/api/handoffs", fc)):
            st1, p1 = _get(self.base, f"{path}?limit=50&offset=0&sort=created_desc", cookie)
            self.assertEqual(st1, 200)
            self.assertEqual(p1["total"], 65)
            self.assertEqual(len(p1["items"]), 50)
            self.assertTrue(p1["has_more"])

            st2, p2 = _get(self.base, f"{path}?limit=50&offset=50&sort=created_desc", cookie)
            self.assertEqual(st2, 200)
            self.assertEqual(p2["total"], 65)
            self.assertEqual(len(p2["items"]), 15)
            self.assertFalse(p2["has_more"])

            ids1 = {x["id"] for x in p1["items"]}
            ids2 = {x["id"] for x in p2["items"]}
            self.assertEqual(len(ids1 & ids2), 0)
            self.assertEqual(len(ids1 | ids2), 65)

            # Invalid pagination rejected safely
            st_bad, _ = _get(self.base, f"{path}?limit=9999&offset=0", cookie)
            self.assertEqual(st_bad, 400)
            st_neg, _ = _get(self.base, f"{path}?limit=10&offset=-1", cookie)
            self.assertEqual(st_neg, 400)

    def test_frontend_wires_responder_and_facility_pagers_and_stale_guards(self):
        html = (REPO_ROOT / "static" / "index.html").read_text(encoding="utf-8")
        js = (REPO_ROOT / "static" / "app.js").read_text(encoding="utf-8")
        self.assertIn('id="taskPager"', html)
        self.assertIn('id="handoffPager"', html)
        self.assertIn("/api/tasks?limit=${PAGE_SIZE}&offset=${taskOffset}", js)
        self.assertIn("/api/handoffs?limit=${PAGE_SIZE}&offset=${handoffOffset}", js)
        self.assertNotIn("/api/tasks?limit=${PAGE_SIZE}&offset=0", js)
        self.assertNotIn("/api/handoffs?limit=${PAGE_SIZE}&offset=0", js)
        self.assertIn("respReqSeq", js)
        self.assertIn("facReqSeq", js)
        self.assertIn("Page ${pageNum} of ${totalPages}", js)


if __name__ == "__main__":
    unittest.main()
