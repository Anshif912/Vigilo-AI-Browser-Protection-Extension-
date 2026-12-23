import os
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BACKEND_DIR = os.path.join(REPO_ROOT, "backend")
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

_td = tempfile.TemporaryDirectory()
os.environ["DATABASE_URL"] = "sqlite:///" + os.path.join(_td.name, "sec_phase2.db").replace("\\", "/")
os.environ["ALLOWED_ORIGINS"] = "https://example-dashboard.test"

from fastapi.testclient import TestClient  # noqa: E402
import main  # noqa: E402
from database.db import engine as db_engine, init_db, SessionLocal  # noqa: E402
from database.models import ThreatRecord  # noqa: E402
from engine.destination_intelligence import _BoundedTTLCache  # noqa: E402
from engine.fusion_engine import ThreatFusionEngine  # noqa: E402
from repositories.threat_repository import ThreatRepository  # noqa: E402
from utils.rate_limiter import SlidingWindowRateLimiter, analysis_rate_limiter  # noqa: E402
from utils.url_redaction import redact_sensitive_query_params  # noqa: E402


def setUpModule():
    init_db()


def tearDownModule():
    db_engine.dispose()
    _td.cleanup()


class TestURLRedaction(unittest.TestCase):
    def test_redacts_sensitive_query_params_and_preserves_safe_ones(self):
        url = (
            "https://suspicious-login.invalid/auth"
            "?access_token=tok123&refresh_token=ref456&code=oauth999"
            "&password=secretpw&email=user@example.com&session=sess1"
            "&reset=rst1&page=2&lang=en"
        )
        redacted = redact_sensitive_query_params(url)
        for secret in ("tok123", "ref456", "oauth999", "secretpw", "user@example.com", "sess1", "rst1"):
            self.assertNotIn(secret, redacted)
        self.assertIn("access_token=[REDACTED]", redacted)
        self.assertIn("refresh_token=[REDACTED]", redacted)
        self.assertIn("code=[REDACTED]", redacted)
        self.assertIn("password=[REDACTED]", redacted)
        self.assertIn("page=2", redacted)
        self.assertIn("lang=en", redacted)

    def test_threat_repository_persists_redacted_url(self):
        engine = ThreatFusionEngine()
        raw_url = "https://g00gle-security-update.xyz/reset?access_token=supersecret123&page=1"
        analysis = engine.analyze(raw_url)
        with SessionLocal() as db:
            rec = ThreatRepository.create_threat_record(db, None, analysis, "g00gle-security-update.xyz")
            self.assertNotIn("supersecret123", rec.url)
            self.assertIn("access_token=[REDACTED]", rec.url)
            self.assertIn("page=1", rec.url)
            self.assertEqual(db.query(ThreatRecord).filter_by(id=rec.id).count(), 1)


class TestRequestSizeLimits(unittest.TestCase):
    def setUp(self):
        analysis_rate_limiter.reset()
        self.client = TestClient(main.app)

    def test_oversized_fields_return_422(self):
        cases = [
            {"url": "https://example.com/" + ("a" * 2050)},
            {"url": "https://example.com", "dom_title": "t" * 513},
            {"url": "https://example.com", "dom_text": "x" * 8001},
            {"url": "https://example.com", "html_content": "h" * 200001},
        ]
        for payload in cases:
            r = self.client.post("/api/analyze-url", json=payload)
            self.assertEqual(r.status_code, 422, f"Expected 422 for oversized payload keys={list(payload.keys())}, got {r.status_code}")

    def test_valid_sized_request_succeeds(self):
        r = self.client.post("/api/analyze-url", json={"url": "https://example.com", "dom_title": "Example"})
        self.assertEqual(r.status_code, 200)


class TestRateLimiting(unittest.TestCase):
    def test_sliding_window_limiter_enforces_429_and_retry_after(self):
        limiter = SlidingWindowRateLimiter(max_requests=3, window_seconds=60)
        for _ in range(3):
            allowed, retry = limiter.check("203.0.113.10")
            self.assertTrue(allowed)
            self.assertEqual(retry, 0)
        allowed, retry = limiter.check("203.0.113.10")
        self.assertFalse(allowed)
        self.assertGreaterEqual(retry, 1)

        # Different IP still allowed
        allowed_other, _ = limiter.check("203.0.113.11")
        self.assertTrue(allowed_other)

    def test_api_returns_429_when_limit_exceeded(self):
        client = TestClient(main.app)
        analysis_rate_limiter.reset()
        orig_max = analysis_rate_limiter.max_requests
        analysis_rate_limiter.max_requests = 2
        try:
            self.assertEqual(client.post("/api/analyze-url", json={"url": "https://example.com"}).status_code, 200)
            self.assertEqual(client.post("/api/analyze-url", json={"url": "https://example.com"}).status_code, 200)
            r3 = client.post("/api/analyze-url", json={"url": "https://example.com"})
            self.assertEqual(r3.status_code, 429)
            self.assertIn("retry-after", {k.lower() for k in r3.headers})
        finally:
            analysis_rate_limiter.max_requests = orig_max
            analysis_rate_limiter.reset()


class TestBoundedTTLCache(unittest.TestCase):
    def test_lru_eviction_and_ttl_expiry_and_concurrency(self):
        cache = _BoundedTTLCache(max_size=2, ttl_seconds=0.2)
        cache.set("k1", {"v": 1})
        cache.set("k2", {"v": 2})
        # Touch k1 so k2 becomes LRU
        self.assertEqual(cache.get("k1"), {"v": 1})
        cache.set("k3", {"v": 3})
        self.assertIsNone(cache.get("k2"))
        self.assertEqual(cache.get("k1"), {"v": 1})
        self.assertEqual(len(cache), 2)

        # TTL expiration
        time.sleep(0.25)
        self.assertIsNone(cache.get("k1"))
        self.assertEqual(len(cache), 0)

        # Concurrency smoke test
        big_cache = _BoundedTTLCache(max_size=1024, ttl_seconds=300)
        def worker(offset: int):
            for i in range(100):
                big_cache.set(f"k-{offset}-{i}", {"i": i})
                big_cache.get(f"k-{offset}-{i}")

        threads = [threading.Thread(target=worker, args=(t,)) for t in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertLessEqual(len(big_cache), 1024)


if __name__ == "__main__":
    unittest.main()
