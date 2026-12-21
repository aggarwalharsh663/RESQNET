"""Regression tests for hardened client IP resolution, duplicate/excessive XFF, and hop pinning."""
import email.message
import unittest
from unittest import mock

import server


def _headers(pairs):
    msg = email.message.Message()
    for k, v in pairs:
        msg.add_header(k, v)
    return msg


class ClientIpHardeningTests(unittest.TestCase):
    def _make_handler(self, peer, header_pairs):
        h = object.__new__(server.Handler)
        h.client_address = (peer, 5000)
        h.headers = _headers(header_pairs)
        return h

    def test_spoofed_prepended_ip_blocked_by_trusted_proxy_hops(self):
        # Client prepends forged 1.2.3.4; single trusted proxy appends real 198.51.100.77
        h = self._make_handler("10.0.0.10", [("X-Forwarded-For", "1.2.3.4, 198.51.100.77")])
        with mock.patch.object(server, "TRUSTED_PROXIES", {"10.0.0.10"}), \
             mock.patch.object(server, "TRUSTED_PROXY_NETWORKS", server._parse_trusted_proxy_networks("10.0.0.0/8")), \
             mock.patch.object(server, "TRUSTED_PROXY_HOPS", 1):
            self.assertEqual(h._client_ip(), "198.51.100.77")

    def test_duplicate_xff_headers_combined_and_validated(self):
        h = self._make_handler("10.0.0.10", [
            ("X-Forwarded-For", "1.2.3.4"),
            ("X-Forwarded-For", "198.51.100.88"),
        ])
        with mock.patch.object(server, "TRUSTED_PROXIES", {"10.0.0.10"}), \
             mock.patch.object(server, "TRUSTED_PROXY_NETWORKS", server._parse_trusted_proxy_networks("10.0.0.0/8")), \
             mock.patch.object(server, "TRUSTED_PROXY_HOPS", 1):
            self.assertEqual(h._client_ip(), "198.51.100.88")

        # One malformed duplicate header rejects the entire chain
        h_bad = self._make_handler("10.0.0.10", [
            ("X-Forwarded-For", "198.51.100.88"),
            ("X-Forwarded-For", "not-an-ip"),
        ])
        with mock.patch.object(server, "TRUSTED_PROXIES", {"10.0.0.10"}), \
             mock.patch.object(server, "TRUSTED_PROXY_NETWORKS", server._parse_trusted_proxy_networks("10.0.0.0/8")), \
             mock.patch.object(server, "TRUSTED_PROXY_HOPS", 0):
            self.assertEqual(h_bad._client_ip(), "10.0.0.10")

    def test_excessive_hops_empty_and_non_xff_headers_safe(self):
        with mock.patch.object(server, "TRUSTED_PROXIES", {"10.0.0.10"}), \
             mock.patch.object(server, "TRUSTED_PROXY_NETWORKS", server._parse_trusted_proxy_networks("10.0.0.0/8")), \
             mock.patch.object(server, "TRUSTED_PROXY_HOPS", 0):
            # 17 hops exceeds MAX (16) -> falls back to verified peer
            too_many = ", ".join(f"203.0.113.{i}" for i in range(17))
            self.assertEqual(self._make_handler("10.0.0.10", [("X-Forwarded-For", too_many)])._client_ip(), "10.0.0.10")
            # Empty XFF -> falls back to peer
            self.assertEqual(self._make_handler("10.0.0.10", [("X-Forwarded-For", "   ")])._client_ip(), "10.0.0.10")
            # Trailing comma (empty entry) -> falls back to peer
            self.assertEqual(self._make_handler("10.0.0.10", [("X-Forwarded-For", "198.51.100.1,")])._client_ip(), "10.0.0.10")
            # X-Real-IP and Forwarded headers are ignored
            h_other = self._make_handler("10.0.0.10", [
                ("X-Real-IP", "203.0.113.5"),
                ("Forwarded", "for=203.0.113.6"),
            ])
            self.assertEqual(h_other._client_ip(), "10.0.0.10")

    def test_hop_count_larger_than_chain_falls_back_to_peer(self):
        h = self._make_handler("10.0.0.10", [("X-Forwarded-For", "198.51.100.10")])
        with mock.patch.object(server, "TRUSTED_PROXIES", {"10.0.0.10"}), \
             mock.patch.object(server, "TRUSTED_PROXY_NETWORKS", server._parse_trusted_proxy_networks("10.0.0.0/8")), \
             mock.patch.object(server, "TRUSTED_PROXY_HOPS", 3):
            self.assertEqual(h._client_ip(), "10.0.0.10")


if __name__ == "__main__":
    unittest.main()
