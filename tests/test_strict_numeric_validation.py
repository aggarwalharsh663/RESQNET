"""Regression tests for Prompt 11: strict numeric validation rejecting booleans & numeric strings."""
import http.client
import json
import threading
import unittest
from http.server import ThreadingHTTPServer

import server
from resqnet.core import Store, RuleError


class StrictNumericValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig_store = server.store
        cls.test_store = Store()
        cls.test_store.provision_account("op-02", "operator", "Operator 02", "OpPass!Num2026")
        server.store = cls.test_store
        server.limiter.reset()
        server.sessions.reset()
        cls.op_tok = server.issue_session("operator", "Operator 02", account_id="op-02")["token"]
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

    def _post(self, path, raw_body, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        hdrs = {"Content-Type": "application/json", **(headers or {})}
        conn.request("POST", path, body=raw_body.encode("utf-8"), headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, json.loads(data)

    def test_boolean_lat_lon_accuracy_rejected_core_and_http(self):
        for lat, lon, acc in [
            (True, 80.1, 5),
            (False, 80.1, 5),
            (12.9, True, 5),
            (12.9, False, 5),
            (12.9, 80.1, True),
            (12.9, 80.1, False),
            (True, True, True),
        ]:
            with self.assertRaises(RuleError):
                self.test_store.submit_report(lat, lon, acc, "+919800000031", "road_crash")
            body = json.dumps({
                "lat": lat, "lon": lon, "accuracy_m": acc,
                "callback": "+919800000031", "incident_type": "road_crash",
            })
            st, _ = self._post("/api/reports", body)
            self.assertEqual(st, 400, f"Expected 400 for {(lat, lon, acc)}, got {st}")

    def test_numeric_strings_null_missing_and_out_of_range_rejected(self):
        bad_payloads = [
            '{"lat":"12.9","lon":80.1,"accuracy_m":5,"callback":"+919800000032","incident_type":"road_crash"}',
            '{"lat":12.9,"lon":"80.1","accuracy_m":5,"callback":"+919800000032","incident_type":"road_crash"}',
            '{"lat":12.9,"lon":80.1,"accuracy_m":"5","callback":"+919800000032","incident_type":"road_crash"}',
            '{"lat":null,"lon":80.1,"callback":"+919800000032","incident_type":"road_crash"}',
            '{"lon":80.1,"callback":"+919800000032","incident_type":"road_crash"}',
            '{"lat":90.001,"lon":80.1,"callback":"+919800000032","incident_type":"road_crash"}',
            '{"lat":-90.001,"lon":80.1,"callback":"+919800000032","incident_type":"road_crash"}',
            '{"lat":12.9,"lon":180.001,"callback":"+919800000032","incident_type":"road_crash"}',
            '{"lat":12.9,"lon":-180.001,"callback":"+919800000032","incident_type":"road_crash"}',
            '{"lat":NaN,"lon":80.1,"callback":"+919800000032","incident_type":"road_crash"}',
            '{"lat":Infinity,"lon":80.1,"callback":"+919800000032","incident_type":"road_crash"}',
            '{"lat":12.9,"lon":80.1,"accuracy_m":-0.1,"callback":"+919800000032","incident_type":"road_crash"}',
        ]
        for raw in bad_payloads:
            st, _ = self._post("/api/reports", raw)
            self.assertEqual(st, 400, f"Expected 400 for {raw}, got {st}")

    def test_boundary_and_valid_int_float_coordinates_accepted(self):
        for i, (lat, lon, acc) in enumerate([
            (-90, -180, 0),
            (90, 180, 100),
            (12, 80, 5),
            (12.9165, 80.1006, 8.5),
        ]):
            phone = f"+9198000033{i:02d}"
            body = json.dumps({
                "lat": lat, "lon": lon, "accuracy_m": acc,
                "callback": phone, "incident_type": "road_crash",
            })
            st, _ = self._post("/api/reports", body)
            self.assertEqual(st, 201, f"Expected 201 for {(lat, lon, acc)}, got {st}")

    def test_boolean_expected_version_rejected(self):
        cid, _ = self.test_store.submit_report(12.9, 80.1, 8, "+919800000039", "road_crash")
        st, _ = self._post(
            f"/api/cases/{cid}/actions",
            json.dumps({"action": "start_review", "expected_version": True}),
            headers={"Authorization": f"Bearer {self.op_tok}"},
        )
        self.assertEqual(st, 400)


if __name__ == "__main__":
    unittest.main()
