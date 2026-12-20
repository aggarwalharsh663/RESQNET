"""Regression tests for the four dynamic security reaudit findings at commit 9c43b4a."""
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

import server
from resqnet.core import RateLimitError, SessionCapacityError, Store


class _Clock:
    def __init__(self, start=1000.0):
        self.t = start

    def __call__(self):
        return self.t


class SecurityReauditFixesTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.clk = _Clock(1000.0)
        self.store = Store(str(Path(self.tmp.name) / "reaudit.db"), clock=self.clk)
        self.store.provision_account("op-01", "operator", "Operator 01", "Op01PassStrong!2026")
        self.orig_store = server.store
        self.orig_sessions = server.sessions
        server.store = self.store
        server.sessions = server.SessionStore(store_ref=self.store)

    def tearDown(self):
        server.store = self.orig_store
        server.sessions = self.orig_sessions
        self.store.close()
        self.tmp.cleanup()

    def _call_who(self, token):
        h = object.__new__(server.Handler)
        h.headers = {"Authorization": f"Bearer {token}"}
        h.client_address = ("127.0.0.1", 5555)
        return h._who(require_csrf=False)

    # ISSUE 1: Legacy session with password_version=None must never bypass auth/disable/rotation
    def test_legacy_session_with_none_password_version_rejected_and_revoked(self):
        sess = server.sessions.issue("operator", "Operator 01", account_id="op-01", password_version=None)
        with self.assertRaises(server.AuthError):
            self._call_who(sess["token"])
        self.assertIsNone(server.sessions.lookup(sess["token"]))

        # Even if password is rotated AND account disabled, legacy session stays rejected
        self.store.rotate_account_password("op-01", "Op01Rotated!2026", actor="admin-cli")
        with self.store.lock:
            with self.store._tx():
                self.store.db.execute("UPDATE accounts SET active=0 WHERE account_id='op-01'")
        sess2 = server.sessions.issue("operator", "Operator 01", account_id="op-01", password_version=None)
        with self.assertRaises(server.AuthError):
            self._call_who(sess2["token"])
        self.assertIsNone(server.sessions.lookup(sess2["token"]))

    # ISSUE 2: Malformed X-Forwarded-For rejected; IPv4 & IPv6 validated cleanly
    def test_xff_rejects_malformed_and_handles_ipv4_ipv6_and_cidr(self):
        h = object.__new__(server.Handler)
        h.client_address = ("10.0.0.10", 5000)

        with mock.patch.object(server, "TRUSTED_PROXIES", {"10.0.0.10"}), \
             mock.patch.object(server, "TRUSTED_PROXY_NETWORKS", server._parse_trusted_proxy_networks("10.0.0.0/8,fd00::/8")):
            # Malformed single entry
            h.headers = {"X-Forwarded-For": "not-an-ip"}
            self.assertEqual(h._client_ip(), "10.0.0.10")

            # Malformed entry anywhere in chain
            h.headers = {"X-Forwarded-For": "203.0.113.5, not-an-ip"}
            self.assertEqual(h._client_ip(), "10.0.0.10")

            # Valid IPv4 chain skipping trusted proxy hop
            h.headers = {"X-Forwarded-For": "203.0.113.7, 10.0.0.20"}
            self.assertEqual(h._client_ip(), "203.0.113.7")

            # Valid IPv6 client behind trusted IPv6 proxy
            h.headers = {"X-Forwarded-For": "2001:db8::1, fd00::5"}
            self.assertEqual(h._client_ip(), "2001:db8::1")

            # All hops trusted -> safe fallback to verified direct peer
            h.headers = {"X-Forwarded-For": "10.0.0.20, 10.0.0.30"}
            self.assertEqual(h._client_ip(), "10.0.0.10")

        # Untrusted peer ignored even with valid XFF
        h.client_address = ("198.51.100.9", 5000)
        h.headers = {"X-Forwarded-For": "203.0.113.7"}
        with mock.patch.object(server, "TRUSTED_PROXIES", {"10.0.0.10"}), \
             mock.patch.object(server, "TRUSTED_PROXY_NETWORKS", server._parse_trusted_proxy_networks("10.0.0.0/8")):
            self.assertEqual(h._client_ip(), "198.51.100.9")

    # ISSUE 3: Session capacity never evicts active sessions; expired sessions are cleaned up
    def test_session_capacity_rejects_new_and_cleans_expired_without_evicting_active(self):
        s1 = self.store.create_session("op-01", "operator", "Operator 01", ttl_s=10, idle_ttl_s=10, max_sessions=2)
        s2 = self.store.create_session("op-01", "operator", "Operator 01", ttl_s=3600, idle_ttl_s=1800, max_sessions=2)

        # At capacity with two active sessions -> reject 3rd, preserve s1 and s2
        with self.assertRaises(SessionCapacityError):
            self.store.create_session("op-01", "operator", "Operator 01", max_sessions=2)
        self.assertIsNotNone(self.store.lookup_session(s1["token"]))
        self.assertIsNotNone(self.store.lookup_session(s2["token"]))

        # After s1 expires, cleanup frees a slot while s2 stays intact
        self.clk.t += 15
        s3 = self.store.create_session("op-01", "operator", "Operator 01", ttl_s=3600, idle_ttl_s=1800, max_sessions=2)
        self.assertIsNone(self.store.lookup_session(s1["token"]))
        self.assertIsNotNone(self.store.lookup_session(s2["token"]))
        self.assertIsNotNone(self.store.lookup_session(s3["token"]))

    # ISSUE 4: Rate-limit exhaustion fails closed and concurrent requests cannot exceed limit
    def test_rate_limit_no_eviction_bypass_and_concurrent_atomicity(self):
        # Victim hits limit (2/2)
        self.store.check_rate_limit("login", "198.51.100.1", limit=2, window_s=60, max_keys=3)
        self.store.check_rate_limit("login", "198.51.100.1", limit=2, window_s=60, max_keys=3)
        # Attacker fills remaining 2 slots
        self.store.check_rate_limit("login", "203.0.113.1", limit=2, window_s=60, max_keys=3)
        self.store.check_rate_limit("login", "203.0.113.2", limit=2, window_s=60, max_keys=3)
        # Additional unique attacker key is rejected (fail closed)
        with self.assertRaises(RateLimitError):
            self.store.check_rate_limit("login", "203.0.113.3", limit=2, window_s=60, max_keys=3)
        # Victim MUST remain blocked
        with self.assertRaises(RateLimitError):
            self.store.check_rate_limit("login", "198.51.100.1", limit=2, window_s=60, max_keys=3)

        # Concurrent requests cannot exceed limit
        self.store.reset_rate_limits()
        barrier = threading.Barrier(8)

        def _hit(_):
            barrier.wait()
            try:
                self.store.check_rate_limit("api", "198.51.100.55", limit=3, window_s=60)
                return "ok"
            except RateLimitError:
                return "429"

        with ThreadPoolExecutor(max_workers=8) as pool:
            outcomes = list(pool.map(_hit, range(8)))
        self.assertEqual(outcomes.count("ok"), 3)
        self.assertEqual(outcomes.count("429"), 5)


if __name__ == "__main__":
    unittest.main()
