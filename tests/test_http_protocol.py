"""Integration tests for Prompt 13: strict Content-Type, HEAD/OPTIONS/TRACE, and CSP on all responses."""
import http.client
import json
import threading
import unittest
from http.server import ThreadingHTTPServer

import server
from resqnet.core import Store


class HttpProtocolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig_store = server.store
        cls.test_store = Store()
        cls.test_store.provision_account("op-02", "operator", "Operator 02", "OpPass!Http2026")
        server.store = cls.test_store
        server.limiter.reset()
        server.sessions.reset()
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

    def _req(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        payload = body.encode("utf-8") if isinstance(body, str) else body
        conn.request(method, path, body=payload, headers=dict(headers or {}))
        resp = conn.getresponse()
        data = resp.read()
        rh = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        return resp.status, rh, data

    def _assert_security_headers(self, hdrs):
        self.assertIn("content-security-policy", hdrs)
        self.assertIn("script-src 'self'", hdrs["content-security-policy"])
        self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
        self.assertEqual(hdrs.get("x-frame-options"), "DENY")
        self.assertEqual(hdrs.get("referrer-policy"), "no-referrer")

    def test_content_type_strict_enforcement(self):
        valid = json.dumps({"lat": 12.9, "lon": 80.1, "accuracy_m": 5, "callback": "+919800000051", "incident_type": "road_crash"})
        # Missing Content-Type -> 415 with CSP
        st, hdrs, _ = self._req("POST", "/api/reports", body=valid, headers={})
        self.assertEqual(st, 415)
        self._assert_security_headers(hdrs)
        # Wrong Content-Type -> 415 with CSP
        st, hdrs, _ = self._req("POST", "/api/reports", body=valid, headers={"Content-Type": "text/plain"})
        self.assertEqual(st, 415)
        self._assert_security_headers(hdrs)
        # Unsupported charset -> 415 with CSP
        st, hdrs, _ = self._req("POST", "/api/reports", body=valid, headers={"Content-Type": "application/json; charset=iso-8859-1"})
        self.assertEqual(st, 415)
        self._assert_security_headers(hdrs)
        # Valid JSON with charset=utf-8 -> 201 with CSP
        st, hdrs, _ = self._req("POST", "/api/reports", body=valid, headers={"Content-Type": "application/json; charset=utf-8"})
        self.assertEqual(st, 201)
        self._assert_security_headers(hdrs)

    def test_head_options_trace_and_unsupported_methods_have_csp(self):
        # HEAD on supported GET routes returns 200, metadata, CSP, and EMPTY body
        for path in ("/", "/api/config"):
            st, hdrs, body = self._req("HEAD", path)
            self.assertEqual(st, 200)
            self.assertEqual(body, b"")
            self._assert_security_headers(hdrs)

        # OPTIONS returns 204 with Allow & CSP and does NOT echo arbitrary Origin
        st, hdrs, body = self._req("OPTIONS", "/api/cases", headers={"Origin": "https://evil.example"})
        self.assertEqual(st, 204)
        self.assertEqual(body, b"")
        self.assertIn("GET", hdrs.get("allow", ""))
        self.assertIn("HEAD", hdrs.get("allow", ""))
        self.assertIn("POST", hdrs.get("allow", ""))
        self.assertNotIn("access-control-allow-origin", hdrs)
        self._assert_security_headers(hdrs)

        # TRACE explicitly rejected with 405, Allow, CSP, and no echoed headers
        st, hdrs, body = self._req("TRACE", "/api/cases", headers={"X-Secret-Probe": "DO-NOT-ECHO"})
        self.assertEqual(st, 405)
        self.assertIn("Allow".lower(), hdrs)
        self.assertNotIn(b"DO-NOT-ECHO", body)
        self._assert_security_headers(hdrs)

        # Unknown method (goes through BaseHTTPRequestHandler.send_error) returns JSON + Allow + CSP
        st, hdrs, _ = self._req("PROPFIND", "/api/cases")
        self.assertEqual(st, 501)
        self.assertIn("allow", hdrs)
        self._assert_security_headers(hdrs)

    def test_csp_on_401_404_429_errors(self):
        # 401
        st, hdrs, _ = self._req("GET", "/api/cases")
        self.assertEqual(st, 401)
        self._assert_security_headers(hdrs)
        # 404
        st, hdrs, _ = self._req("GET", "/api/does-not-exist")
        self.assertEqual(st, 404)
        self._assert_security_headers(hdrs)
        # 429
        for i in range(32):
            st, hdrs, _ = self._req("POST", "/api/reports", body=json.dumps({
                "lat": 12.9, "lon": 80.1, "accuracy_m": 5, "callback": f"+91980004{i:04d}", "incident_type": "road_crash"
            }), headers={"Content-Type": "application/json"})
            if st == 429:
                self._assert_security_headers(hdrs)
                self.assertIn("retry-after", hdrs)
                break
        else:
            self.fail("Expected HTTP 429 rate limit")


if __name__ == "__main__":
    unittest.main()
