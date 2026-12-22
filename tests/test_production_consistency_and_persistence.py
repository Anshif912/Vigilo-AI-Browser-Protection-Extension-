import os
import sys
import tempfile
import unittest
from unittest.mock import patch

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BACKEND_DIR = os.path.join(REPO_ROOT, "backend")
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from database.models import (  # noqa: E402
    Base,
    Campaign,
    ThreatEvidence,
    ThreatIOC,
    ThreatRecord,
    ThreatScoreBreakdown,
    ThreatTag,
    ThreatTimeline,
)
from engine.ai_explanation_generator import AIExplanationGenerator  # noqa: E402
from engine.fusion_engine import ThreatFusionEngine  # noqa: E402
from services.threat_intelligence_service import ThreatIntelligenceService  # noqa: E402


class TestProductionConsistencyAndPersistence(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        db_path = os.path.join(self._tmpdir.name, "test_vigilo.db").replace("\\", "/")
        self.engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})
        Base.metadata.create_all(bind=self.engine)
        self.TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=self.engine)
        self.fusion = ThreatFusionEngine()

    def tearDown(self):
        self.engine.dispose()
        self._tmpdir.cleanup()

    def test_01_safe_http_example_com_explanation_consistency(self):
        result = self.fusion.analyze("http://example.com")
        self.assertEqual(result.status, "Safe")
        self.assertEqual(result.overall_status, "Safe")
        self.assertEqual(result.threat_status, "Safe")
        self.assertLessEqual(result.threat_score, 15)
        self.assertEqual(result.category, "Legitimate Domain")
        self.assertEqual(result.attack_type, "None")
        self.assertEqual(result.why_blocked, [])
        self.assertNotIn("close this browser tab", result.recommended_action.lower())
        self.assertNotIn("attempting to imitate", result.risk_reasoning_summary.lower())
        self.assertNotIn("phishing websites", result.risk_reasoning_summary.lower())
        self.assertNotIn("legitimacy: false", result.reason.lower())
        # Transport security warning preserved separately from phishing verdict
        self.assertIn("http", result.risk_reasoning_summary.lower())
        self.assertIn("not treated as evidence of phishing", result.risk_reasoning_summary.lower())
        self.assertEqual(result.ai_explanation["threat_type"], "Clean Infrastructure")

    def test_02_safe_https_and_official_login_consistency(self):
        for url in ("https://google.com", "https://github.com/login"):
            result = self.fusion.analyze(url)
            self.assertEqual(result.status, "Safe")
            self.assertEqual(result.attack_type, "None")
            self.assertEqual(result.category, "Legitimate Domain")
            self.assertEqual(result.why_blocked, [])
            self.assertNotIn("close this browser tab", result.recommended_action.lower())
            self.assertNotIn("phishing websites", result.risk_reasoning_summary.lower())

    def test_03_threat_verdict_preserves_warning_explanation(self):
        result = self.fusion.analyze("https://g00gle-security-update.xyz")
        self.assertIn(result.status, ("High Risk", "Critical"))
        self.assertGreaterEqual(result.threat_score, 75)
        self.assertIn("close this browser tab", result.recommended_action.lower())
        self.assertNotEqual(result.attack_type, "None")

    def test_04_safe_analysis_is_not_persisted(self):
        safe_result = self.fusion.analyze("http://example.com")
        with patch("services.threat_intelligence_service.SessionLocal", self.TestSessionLocal):
            outcome = ThreatIntelligenceService.process_and_store_threat(safe_result)
        self.assertEqual(outcome["status"], "skipped")
        with self.TestSessionLocal() as db:
            self.assertEqual(db.query(ThreatRecord).count(), 0)
            self.assertEqual(db.query(Campaign).count(), 0)

    def test_05_qualifying_threat_persists_once_with_enrichment_and_campaign(self):
        threat_result = self.fusion.analyze("https://g00gle-security-update.xyz")
        self.assertNotEqual(threat_result.status, "Safe")
        self.assertGreaterEqual(threat_result.threat_score, 51)

        with patch("services.threat_intelligence_service.SessionLocal", self.TestSessionLocal):
            outcome = ThreatIntelligenceService.process_and_store_threat(threat_result)
        self.assertEqual(outcome["status"], "saved")

        with self.TestSessionLocal() as db:
            records = db.query(ThreatRecord).all()
            self.assertEqual(len(records), 1)
            rec = records[0]
            self.assertEqual(rec.analysis_id, threat_result.analysis_id)
            self.assertEqual(rec.processing_status, "COMPLETE")
            self.assertTrue(rec.investigation_ready)
            self.assertIsNotNone(rec.campaign_id)
            self.assertEqual(db.query(Campaign).count(), 1)
            self.assertEqual(db.query(ThreatEvidence).filter_by(threat_id=rec.id).count(), 1)
            self.assertEqual(db.query(ThreatIOC).filter_by(threat_id=rec.id).count(), 1)
            self.assertEqual(db.query(ThreatScoreBreakdown).filter_by(threat_id=rec.id).count(), 1)
            self.assertGreaterEqual(db.query(ThreatTag).filter_by(threat_id=rec.id).count(), 1)
            self.assertGreaterEqual(db.query(ThreatTimeline).filter_by(threat_id=rec.id).count(), 1)

    def test_06_duplicate_processing_is_idempotent(self):
        threat_result = self.fusion.analyze("https://g00gle-security-update.xyz")
        with patch("services.threat_intelligence_service.SessionLocal", self.TestSessionLocal):
            first = ThreatIntelligenceService.process_and_store_threat(threat_result)
            second = ThreatIntelligenceService.process_and_store_threat(threat_result)

        self.assertEqual(first["status"], "saved")
        self.assertEqual(second["status"], "duplicate")
        self.assertEqual(first["threat_id"], second["threat_id"])

        with self.TestSessionLocal() as db:
            self.assertEqual(db.query(ThreatRecord).count(), 1)
            camp = db.query(Campaign).first()
            self.assertEqual(camp.occurrences, 1)

    def test_07_database_error_returns_failed_and_logs_exception(self):
        threat_result = self.fusion.analyze("https://g00gle-security-update.xyz")
        with patch("services.threat_intelligence_service.SessionLocal", self.TestSessionLocal), \
             patch("repositories.threat_repository.ThreatRepository.create_threat_record", side_effect=RuntimeError("simulated DB write failure")), \
             patch("services.threat_intelligence_service.logger.exception") as mock_log:
            outcome = ThreatIntelligenceService.process_and_store_threat(threat_result)

        self.assertEqual(outcome["status"], "failed")
        self.assertIn("simulated DB write failure", outcome["error"])
        self.assertTrue(mock_log.called)
        with self.TestSessionLocal() as db:
            self.assertEqual(db.query(ThreatRecord).count(), 0)

    def test_08_unverified_explanation_is_consistent(self):
        ai_exp = AIExplanationGenerator.generate({
            "url": "https://unreachable.example",
            "status": "UNVERIFIED",
            "threat_score": 15,
            "confidence": 65,
            "confidence_level": "Medium",
            "website_identity": "Unverified Destination",
            "category": "Unreachable Destination",
            "sub_category": "DNS Resolution Failure",
            "connection_security": "Unable to Verify",
            "transport_protocol": "HTTPS",
            "structured_evidence": {"matched_rules": []},
            "ioc": {"registered_domain": "unreachable.example"},
        })
        self.assertEqual(ai_exp["threat_type"], "Unverified Destination")
        self.assertIn("could not verify", ai_exp["ai_explanation_summary"].lower())
        self.assertNotIn("close this browser tab", ai_exp["dynamic_recommendations"][0].lower())


if __name__ == "__main__":
    unittest.main()
