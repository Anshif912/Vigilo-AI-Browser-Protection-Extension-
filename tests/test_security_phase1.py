import os
import socket
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BACKEND_DIR = os.path.join(REPO_ROOT, "backend")
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

# Configure isolated temp DB before importing main
_td = tempfile.TemporaryDirectory()
os.environ["DATABASE_URL"] = "sqlite:///" + os.path.join(_td.name, "sec_phase1.db").replace("\\", "/")
os.environ["ALLOWED_ORIGINS"] = "https://example-dashboard.test"

from fastapi.testclient import TestClient  # noqa: E402
import main  # noqa: E402
from database.db import engine as db_engine, init_db  # noqa: E402
from engine.destination_intelligence import (  # noqa: E402
    DestinationIntelligenceEngine,
    MAX_REDIRECTS,
    is_public_ip,
    resolve_and_validate_host,
)


def setUpModule():
    init_db()


def tearDownModule():
    db_engine.dispose()
    _td.cleanup()


class TestSSRFProtection(unittest.TestCase):
    def setUp(self):
        DestinationIntelligenceEngine._cache.clear()

    def test_public_ipv4_and_ipv6_allowed(self):
        self.assertTrue(is_public_ip("93.184.216.34"))
        self.assertTrue(is_public_ip("1.1.1.1"))
        self.assertTrue(is_public_ip("2606:2800:220:1:248:1893:25c8:1946"))

    def test_private_loopback_metadata_ipv4_blocked(self):
        for ip in ("127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "0.0.0.0"):
            self.assertFalse(is_public_ip(ip), f"Expected {ip} to be blocked")

    def test_ipv6_loopback_link_local_and_mapped_blocked(self):
        for ip in ("::1", "fe80::1", "fc00::1", "fd12:3456:789a::1", "::ffff:127.0.0.1", "::ffff:169.254.169.254"):
            self.assertFalse(is_public_ip(ip), f"Expected {ip} to be blocked")

    def test_mixed_public_and_private_dns_blocked(self):
        fake_dns = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443)),
        ]
        with patch("engine.destination_intelligence.socket.getaddrinfo", return_value=fake_dns):
            ips, err = resolve_and_validate_host("rebind-test.invalid", 443)
        self.assertEqual(ips, [])
        self.assertIn("SSRF", err)

    def test_analyze_destination_blocks_metadata_and_unsupported_scheme(self):
        res_meta = DestinationIntelligenceEngine.analyze_destination("http://169.254.169.254/latest/meta-data/")
        self.assertEqual(res_meta["dns_status"], "BLOCKED")
        self.assertFalse(res_meta["reachable"])

        res_file = DestinationIntelligenceEngine.analyze_destination("file:///etc/passwd")
        self.assertEqual(res_file["dns_status"], "BLOCKED")
        self.assertFalse(res_file["reachable"])

    def test_redirect_to_private_ip_blocked(self):
        # Hop 0 (public domain) returns 302 -> http://127.0.0.1/admin
        mock_conn = MagicMock()
        mock_resp = MagicMock()
        mock_resp.status = 302
        mock_resp.getheader.return_value = "http://127.0.0.1/admin"
        mock_conn.getresponse.return_value = mock_resp

        with patch("engine.destination_intelligence._PinnedHTTPConnection", return_value=mock_conn) as mock_cls:
            res = DestinationIntelligenceEngine._send_pinned_head(
                "http://public-test.invalid/start",
                initial_ips=["93.184.216.34"],
            )
        self.assertEqual(mock_cls.call_count, 1)  # NEVER connected to 127.0.0.1
        self.assertIn("SSRF", res["blocked_reason"])

    def test_redirect_loop_detected(self):
        mock_conn = MagicMock()
        mock_resp = MagicMock()
        mock_resp.status = 302
        mock_resp.getheader.return_value = "http://loop-test.invalid/a"
        mock_conn.getresponse.return_value = mock_resp

        with patch("engine.destination_intelligence._PinnedHTTPConnection", return_value=mock_conn):
            res = DestinationIntelligenceEngine._send_pinned_head(
                "http://loop-test.invalid/a",
                initial_ips=["93.184.216.34"],
            )
        self.assertEqual(res["blocked_reason"], "Redirect loop detected.")

    def test_excessive_redirects_capped(self):
        hop_counter = {"n": 0}

        def make_resp():
            hop_counter["n"] += 1
            r = MagicMock()
            r.status = 302
            r.getheader.return_value = f"http://redir-test.invalid/hop-{hop_counter['n']}"
            return r

        mock_conn = MagicMock()
        mock_conn.getresponse.side_effect = make_resp

        with patch("engine.destination_intelligence._PinnedHTTPConnection", return_value=mock_conn), \
             patch("engine.destination_intelligence.resolve_and_validate_host", return_value=(["93.184.216.34"], None)):
            res = DestinationIntelligenceEngine._send_pinned_head(
                "http://redir-test.invalid/hop-0",
                initial_ips=["93.184.216.34"],
                max_redirects=MAX_REDIRECTS,
            )
        self.assertIn("maximum redirect limit", res["blocked_reason"].lower())
        self.assertEqual(hop_counter["n"], MAX_REDIRECTS + 1)

    def test_dns_rebinding_uses_pinned_ip_not_second_dns_lookup(self):
        fake_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 80))]
        mock_conn = MagicMock()
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.getheader.return_value = None
        mock_conn.getresponse.return_value = mock_resp

        with patch("engine.destination_intelligence.socket.getaddrinfo", return_value=fake_dns) as mock_dns, \
             patch("engine.destination_intelligence._PinnedHTTPConnection", return_value=mock_conn) as mock_http:
            res = DestinationIntelligenceEngine.analyze_destination("http://pinned-test.invalid/page")

        # DNS resolved exactly once; HTTP connection pinned directly to 93.184.216.34
        self.assertEqual(mock_dns.call_count, 1)
        mock_http.assert_called_once()
        self.assertEqual(mock_http.call_args[0][0], "93.184.216.34")
        self.assertEqual(res["http_status"], 200)


class TestAdminAPIAuthAndPagination(unittest.TestCase):
    PRIVATE_ENDPOINTS = [
        "/api/threats",
        "/api/threats/nonexistent-id",
        "/api/threats/nonexistent-id/score",
        "/api/threats/nonexistent-id/ioc",
        "/api/threats/nonexistent-id/tags",
        "/api/threats/nonexistent-id/investigation",
        "/api/campaigns",
        "/api/campaigns/nonexistent-id",
        "/api/campaigns/nonexistent-id/timeline",
        "/api/stats",
    ]

    def setUp(self):
        self.client = TestClient(main.app)

    def test_fail_closed_when_admin_key_unset(self):
        with patch.dict(os.environ, {"VIGILO_ADMIN_API_KEY": ""}, clear=False):
            for ep in self.PRIVATE_ENDPOINTS:
                r = self.client.get(ep)
                self.assertEqual(r.status_code, 403, f"Expected 403 on {ep}, got {r.status_code}")

    def test_missing_or_invalid_key_rejected(self):
        with patch.dict(os.environ, {"VIGILO_ADMIN_API_KEY": "test-admin-secret-key"}, clear=False):
            for ep in self.PRIVATE_ENDPOINTS:
                r_missing = self.client.get(ep)
                self.assertEqual(r_missing.status_code, 401, f"Expected 401 on {ep}, got {r_missing.status_code}")
                r_bad = self.client.get(ep, headers={"X-API-Key": "wrong-key"})
                self.assertEqual(r_bad.status_code, 403, f"Expected 403 on {ep}, got {r_bad.status_code}")

    def test_authorized_access_and_pagination_bounds(self):
        with patch.dict(os.environ, {"VIGILO_ADMIN_API_KEY": "test-admin-secret-key"}, clear=False):
            # Bearer auth works
            r_stats = self.client.get("/api/stats", headers={"Authorization": "Bearer test-admin-secret-key"})
            self.assertEqual(r_stats.status_code, 200)
            self.assertIn("total_threats", r_stats.json())

            # X-API-Key auth works
            r_threats = self.client.get("/api/threats", headers={"X-API-Key": "test-admin-secret-key"})
            self.assertEqual(r_threats.status_code, 200)
            self.assertIsInstance(r_threats.json(), list)

            r_camps = self.client.get("/api/campaigns", headers={"X-API-Key": "test-admin-secret-key"})
            self.assertEqual(r_camps.status_code, 200)

            # Pagination bounds enforced
            self.assertEqual(
                self.client.get("/api/threats?limit=201", headers={"X-API-Key": "test-admin-secret-key"}).status_code,
                422,
            )
            self.assertEqual(
                self.client.get("/api/threats?limit=0", headers={"X-API-Key": "test-admin-secret-key"}).status_code,
                422,
            )
            self.assertEqual(
                self.client.get("/api/threats?limit=200", headers={"X-API-Key": "test-admin-secret-key"}).status_code,
                200,
            )

    def test_public_endpoints_remain_accessible(self):
        with patch.dict(os.environ, {"VIGILO_ADMIN_API_KEY": "test-admin-secret-key"}, clear=False):
            self.assertEqual(self.client.get("/").status_code, 200)
            self.assertEqual(self.client.get("/api/health").status_code, 200)


if __name__ == "__main__":
    unittest.main()
