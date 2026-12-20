"""Tests for durable, bounded, multi-process-safe SQLite sessions and rate limits."""
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import server
from resqnet.core import RateLimitError, SessionCapacityError, Store, hash_session_token


class _Clock:
    def __init__(self, start=1000.0):
        self.t = start

    def __call__(self):
        return self.t


class DurableSessionsAndRateLimitsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.tmp.name) / "shared_state.db")
        self.clk = _Clock(1000.0)
        self.store_a = Store(self.db_path, clock=self.clk)
        self.store_b = Store(self.db_path, clock=self.clk)

    def tearDown(self):
        self.store_a.close()
        self.store_b.close()
        self.tmp.cleanup()

    def test_session_hashed_persists_across_restart_and_revokes_across_processes(self):
        sess = self.store_a.create_session("op-01", "operator", "Operator 01", ttl_s=3600, idle_ttl_s=1800)
        tok = sess["token"]

        # Only SHA-256 digest stored in DB, never plaintext token
        row = self.store_a.db.execute("SELECT token_hash FROM sessions").fetchone()
        self.assertTrue(row["token_hash"].startswith("sha256:"))
        self.assertNotIn(tok, row["token_hash"])
        self.assertEqual(row["token_hash"], hash_session_token(tok))

        # Process B immediately sees the session
        seen_b = self.store_b.lookup_session(tok, idle_ttl_s=1800)
        self.assertIsNotNone(seen_b)
        self.assertEqual(seen_b["account_id"], "op-01")

        # Simulate restart of process A
        self.store_a.close()
        self.store_a = Store(self.db_path, clock=self.clk)
        self.assertIsNotNone(self.store_a.lookup_session(tok, idle_ttl_s=1800))

        # Revocation in process B is immediately visible in process A
        self.store_b.revoke_session(tok)
        self.assertIsNone(self.store_a.lookup_session(tok, idle_ttl_s=1800))

    def test_session_idle_and_absolute_expiry_and_bound(self):
        # Idle expiry
        s1 = self.store_a.create_session("op-01", "operator", "Operator 01", ttl_s=3600, idle_ttl_s=60)
        self.clk.t += 30
        self.assertIsNotNone(self.store_a.lookup_session(s1["token"], idle_ttl_s=60))
        self.clk.t += 61
        self.assertIsNone(self.store_a.lookup_session(s1["token"], idle_ttl_s=60))

        # Absolute expiry (even when kept active)
        s2 = self.store_a.create_session("op-01", "operator", "Operator 01", ttl_s=100, idle_ttl_s=60)
        self.clk.t += 50
        self.assertIsNotNone(self.store_a.lookup_session(s2["token"], idle_ttl_s=60))
        self.clk.t += 51
        self.assertIsNone(self.store_a.lookup_session(s2["token"], idle_ttl_s=60))

        # Bounded growth cap: reject new session creation when full (never evict active sessions)
        self.store_a.reset_sessions()
        active = [
            self.store_a.create_session(f"op-{i}", "operator", f"Op {i}", max_sessions=5)
            for i in range(5)
        ]
        with self.assertRaises(SessionCapacityError):
            self.store_a.create_session("op-overflow", "operator", "Op Overflow", max_sessions=5)
        # All 5 existing active sessions remain preserved
        for s in active:
            self.assertIsNotNone(self.store_a.lookup_session(s["token"]))
        cnt = self.store_a.db.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
        self.assertEqual(cnt, 5)

    def test_rate_limiter_shared_across_processes_bounded_and_fail_closed(self):
        # Shared enforcement across store_a and store_b
        self.store_a.check_rate_limit("auth_login", "10.0.0.1", limit=3, window_s=60)
        self.store_b.check_rate_limit("auth_login", "10.0.0.1", limit=3, window_s=60)
        self.store_a.check_rate_limit("auth_login", "10.0.0.1", limit=3, window_s=60)
        with self.assertRaises(RateLimitError):
            self.store_b.check_rate_limit("auth_login", "10.0.0.1", limit=3, window_s=60)

        # Window expiry resets cleanly
        self.clk.t += 61
        self.store_b.check_rate_limit("auth_login", "10.0.0.1", limit=3, window_s=60)

        # High-cardinality attacker keys stay strictly bounded (fail closed, never evict active victim keys)
        self.store_a.reset_rate_limits()
        for i in range(5):
            self.store_a.check_rate_limit("submit", f"203.0.113.{i}", limit=1, window_s=60, max_keys=5)
        with self.assertRaises(RateLimitError):
            self.store_a.check_rate_limit("submit", "203.0.113.99", limit=1, window_s=60, max_keys=5)
        # Victim key 203.0.113.0 was NOT evicted and remains limited
        with self.assertRaises(RateLimitError):
            self.store_a.check_rate_limit("submit", "203.0.113.0", limit=1, window_s=60, max_keys=5)
        cnt = self.store_a.db.execute("SELECT COUNT(*) FROM rate_limits").fetchone()[0]
        self.assertEqual(cnt, 5)

        # Fail closed on SQLite operational error
        with mock.patch.object(self.store_a, "_tx", side_effect=sqlite3.OperationalError("disk busy")):
            with self.assertRaises(RateLimitError):
                self.store_a.check_rate_limit("auth_login", "10.0.0.2", limit=5, window_s=60)

    def test_trusted_proxy_client_ip_handling(self):
        h = object.__new__(server.Handler)
        h.client_address = ("198.51.100.5", 5000)
        h.headers = {"X-Forwarded-For": "203.0.113.99"}

        # Untrusted peer: X-Forwarded-For ignored
        with mock.patch.object(server, "TRUSTED_PROXIES", set()):
            self.assertEqual(h._client_ip(), "198.51.100.5")

        # Trusted proxy peer: rightmost untrusted client IP extracted
        h.client_address = ("10.0.0.10", 5000)
        h.headers = {"X-Forwarded-For": "203.0.113.42, 10.0.0.20"}
        with mock.patch.object(server, "TRUSTED_PROXIES", {"10.0.0.10", "10.0.0.20"}):
            self.assertEqual(h._client_ip(), "203.0.113.42")


if __name__ == "__main__":
    unittest.main()
