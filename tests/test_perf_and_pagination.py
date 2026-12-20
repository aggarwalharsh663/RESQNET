"""Regression tests for Prompt 3: SQL-aggregated metrics and paginated responder/facility views."""
import http.client
import json
import threading
import unittest
from http.server import ThreadingHTTPServer

import server
from resqnet.core import Store


class PerfAndPaginationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig_store = server.store
        cls.test_store = Store()
        cls.test_store.provision_account("op-02", "operator", "Operator 02", "OpPass!Perf2026")
        cls.test_store.provision_account("resp-sim-07", "responder", "SIM-07", "Resp07!Perf2026")
        cls.test_store.provision_account("resp-sim-03", "responder", "SIM-03", "Resp03!Perf2026")
        cls.test_store.provision_account("fac-city", "facility", "City Hospital ED (simulated)", "FacCity!Perf2026")
        server.store = cls.test_store
        server.limiter.reset()
        server.sessions.reset()
        cls.op_tok = server.issue_session("operator", "Operator 02", account_id="op-02")["token"]
        cls.r7_tok = server.issue_session("responder", "SIM-07", account_id="resp-sim-07")["token"]
        cls.r3_tok = server.issue_session("responder", "SIM-03", account_id="resp-sim-03")["token"]
        cls.fc_tok = server.issue_session("facility", "City Hospital ED (simulated)", account_id="fac-city")["token"]

        # Seed 15 cases for SIM-07 -> City Hospital ED and 2 for SIM-03 -> North Trauma
        t = cls.test_store.clock()
        rows = []
        evs = []
        for i in range(15):
            st = "ARRIVED" if i < 10 else "COORDINATING"
            rows.append((
                f"RQ-{2000 + i}", t - (100 - i), st, "operator", 1,
                12.9 + i * 0.001, 80.1, 8.0, f"Pin {i}", f"+91981111{i:04d}",
                "road_crash", "Call 9876543210", 0, f"tok-{i}", 1, 1, 1,
                "SIM-07", "City Hospital ED (simulated)", t - 50, t - 20, t - 10, None, 0,
            ))
            evs.append((f"EVT-p-{i}", f"RQ-{2000 + i}", t - 50, "witness", "w", "submit", "", "RECEIVED", "", ""))
        for i in range(2):
            rows.append((
                f"RQ-{3000 + i}", t - i, "COORDINATING", "operator", 1,
                12.95, 80.15, 8.0, f"Other {i}", f"+91982222{i:04d}",
                "road_crash", "", 0, f"otok-{i}", 1, 1, 1,
                "SIM-03", "North Trauma Centre (simulated)", t - 5, None, t - 5, None, 0,
            ))
        cls.test_store.db.executemany(
            "INSERT INTO cases(id,created,state,owner,version,lat,lon,accuracy_m,landmark,callback,"
            "incident_type,context,media_consent,witness_token,callback_verified,location_confirmed,"
            "duplicates_checked,responder,facility,task_sent,summary_sent,last_update,merged_into,escalated)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            rows,
        )
        cls.test_store.db.executemany(
            "INSERT INTO events(event_id,case_id,ts,role,actor,action,from_state,to_state,reason,correlation_id)"
            " VALUES(?,?,?,?,?,?,?,?,?,?)",
            evs,
        )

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

    def _get(self, path, token):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("GET", path, headers={"Authorization": f"Bearer {token}"})
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, json.loads(data)

    def test_responder_pagination_no_duplicates_or_leaks(self):
        seen = []
        offset = 0
        while True:
            st, page = self._get(f"/api/tasks?limit=4&offset={offset}&sort=created_desc", self.r7_tok)
            self.assertEqual(st, 200)
            self.assertEqual(page["total"], 15)
            ids = [x["id"] for x in page["items"]]
            seen.extend(ids)
            if not page["has_more"]:
                break
            offset += 4
        self.assertEqual(len(seen), 15)
        self.assertEqual(len(set(seen)), 15)
        # No SIM-03 tasks leaked
        self.assertTrue(all(not x.startswith("RQ-300") for x in seen))

    def test_facility_pagination_filtering_and_redaction(self):
        st, page = self._get("/api/handoffs?limit=5&offset=0&state=ARRIVED", self.fc_tok)
        self.assertEqual(st, 200)
        self.assertEqual(page["total"], 10)
        self.assertEqual(len(page["items"]), 5)
        self.assertTrue(page["has_more"])
        for h in page["items"]:
            self.assertEqual(h["state"], "ARRIVED")
            self.assertNotIn("callback", h)
            self.assertNotIn("9876543210", h["context"])

    def test_invalid_pagination_and_sort_rejected(self):
        for path in (
            "/api/tasks?limit=201",
            "/api/tasks?limit=0",
            "/api/tasks?offset=-1",
            "/api/tasks?sort=drop_table",
            "/api/handoffs?limit=500",
            "/api/metrics?since_hours=0",
            "/api/metrics?since_hours=99999",
        ):
            tok = self.op_tok if path.startswith("/api/metrics") else (self.fc_tok if path.startswith("/api/handoffs") else self.r7_tok)
            st, _ = self._get(path, tok)
            self.assertEqual(st, 400, f"Expected 400 for {path}, got {st}")

    def test_metrics_sql_window_and_query_plan_uses_indexes(self):
        st, m_all = self._get("/api/metrics", self.op_tok)
        self.assertEqual(st, 200)
        self.assertEqual(m_all["cases"], 17)

        st, m_win = self._get("/api/metrics?since_hours=24", self.op_tok)
        self.assertEqual(st, 200)
        self.assertEqual(m_win["cases"], 17)

        plan_r = " ".join(str(r[3]) for r in self.test_store.db.execute(
            "EXPLAIN QUERY PLAN SELECT id FROM cases WHERE responder='SIM-07' AND state IN ('COORDINATING','ASSIGNED','EN_ROUTE','ARRIVED') ORDER BY created DESC, id DESC LIMIT 50"
        ))
        self.assertIn("idx_cases_responder_state_created", plan_r)

        plan_f = " ".join(str(r[3]) for r in self.test_store.db.execute(
            "EXPLAIN QUERY PLAN SELECT id FROM cases WHERE facility='City Hospital ED (simulated)' ORDER BY created DESC, id DESC LIMIT 50"
        ))
        self.assertIn("idx_cases_facility_created", plan_f)


if __name__ == "__main__":
    unittest.main()
