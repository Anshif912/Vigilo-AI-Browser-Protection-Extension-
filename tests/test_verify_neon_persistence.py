import os
import sys
import tempfile
import unittest

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BACKEND_DIR = os.path.join(REPO_ROOT, "backend")
TOOLS_DIR = os.path.join(REPO_ROOT, "tools")
for p in (BACKEND_DIR, TOOLS_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

from database.models import Base, ThreatRecord  # noqa: E402
import verify_neon_persistence as vnp  # noqa: E402


class TestVerifyNeonPersistence(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self._tmpdir.name, "verify_test.db").replace("\\", "/")
        self.db_url = f"sqlite:///{self.db_path}"
        engine = create_engine(self.db_url, connect_args={"check_same_thread": False})
        Base.metadata.create_all(bind=engine)
        engine.dispose()

    def tearDown(self):
        self._tmpdir.cleanup()

    def test_synthetic_analysis_uses_invalid_domain_and_high_risk(self):
        synth = vnp.build_synthetic_analysis("abc123")
        self.assertTrue(synth.analysis_id.startswith("anl_verify_neon_"))
        self.assertIn(".invalid", synth.url)
        self.assertGreaterEqual(synth.threat_score, 51)
        self.assertNotEqual(synth.status, "Safe")

    def test_refuses_non_postgres_url_by_default(self):
        with self.assertRaises(ValueError):
            vnp.verify_persistence(self.db_url)

    def test_end_to_end_savepoint_verification_and_rollback(self):
        res = vnp.verify_persistence(self.db_url, allow_non_postgres_for_test=True)
        self.assertEqual(res["first_result"], "saved")
        self.assertEqual(res["duplicate_result"], "duplicate")
        self.assertEqual(res["enrichment_status"], "COMPLETE")
        self.assertTrue(res["rollback_verified"])
        self.assertTrue(res["counts_unchanged"])
        self.assertEqual(res["in_tx_counts"]["campaigns"], 1)
        self.assertEqual(res["in_tx_counts"]["threat_records"], 1)
        self.assertEqual(res["in_tx_counts"]["threat_evidence"], 1)
        self.assertEqual(res["in_tx_counts"]["threat_iocs"], 1)
        self.assertEqual(res["in_tx_counts"]["threat_score_breakdowns"], 1)
        self.assertGreaterEqual(res["in_tx_counts"]["threat_tags"], 1)
        self.assertGreaterEqual(res["in_tx_counts"]["threat_timelines"], 1)
        self.assertEqual(res["baseline_counts"], res["post_rollback_counts"])

        # Double-check in a fresh engine that ZERO synthetic rows remain
        engine = create_engine(self.db_url, connect_args={"check_same_thread": False})
        try:
            SessionLocal = sessionmaker(bind=engine)
            with SessionLocal() as db:
                self.assertEqual(db.query(ThreatRecord).count(), 0)
        finally:
            engine.dispose()


if __name__ == "__main__":
    unittest.main()
