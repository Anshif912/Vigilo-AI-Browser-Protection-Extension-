import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BACKEND_DIR = os.path.join(REPO_ROOT, "backend")
TOOLS_DIR = os.path.join(REPO_ROOT, "tools")
for p in (BACKEND_DIR, TOOLS_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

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
import retention_cleanup as rc  # noqa: E402


class TestPrivacyPolicyAndFonts(unittest.TestCase):
    def test_privacy_policy_reflects_neon_render_and_redaction(self):
        path = os.path.join(REPO_ROOT, "docs", "VIGILO_PRIVACY_POLICY_DRAFT.md")
        text = open(path, "r", encoding="utf-8").read()
        self.assertIn("Neon PostgreSQL", text)
        self.assertIn("Render", text)
        self.assertNotIn("threats.db", text)
        self.assertIn("[REDACTED]", text)
        self.assertIn("protectionEnabled", text)
        self.assertIn("VIGILO_ADMIN_API_KEY", text)
        self.assertIn("90 days", text)
        self.assertIn("created_at", text)
        self.assertIn("referential integrity", text.lower())
        self.assertIn("orphaned", text.lower())
        self.assertIn("tools/retention_cleanup.py", text)
        # Owner placeholders must remain explicit, never invented
        for placeholder in ("[DEVELOPER_OR_ORGANIZATION_NAME]", "[SUPPORT_EMAIL]", "[PUBLIC_PRIVACY_POLICY_URL]", "[EFFECTIVE_DATE]", "[LAST_UPDATED_DATE]"):
            self.assertIn(placeholder, text)

    def test_extension_html_has_no_external_google_fonts(self):
        for fname in ("popup.html", "blocked.html", "warning.html"):
            p = os.path.join(REPO_ROOT, "extension", fname)
            html = open(p, "r", encoding="utf-8").read()
            self.assertNotIn("fonts.googleapis.com", html, fname)
            self.assertNotIn("fonts.gstatic.com", html, fname)


class TestRetentionCleanup(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self._td.name, "retention_test.db").replace("\\", "/")
        self.db_url = f"sqlite:///{self.db_path}"
        self.engine = create_engine(self.db_url, connect_args={"check_same_thread": False})
        Base.metadata.create_all(bind=self.engine)
        self.Session = sessionmaker(bind=self.engine)

        # Seed 1 old threat (with orphan campaign) + 1 recent threat (with active campaign)
        with self.Session() as db:
            old_camp = Campaign(id="camp-old", name="Old Camp", target_brand="Old", attack_type="Phishing", first_seen="2025-01-01T00:00:00Z", last_seen="2025-01-01T00:00:00Z", created_at="2025-01-01T00:00:00Z")
            new_camp = Campaign(id="camp-new", name="New Camp", target_brand="New", attack_type="Phishing", first_seen="2026-12-20T00:00:00Z", last_seen="2026-12-20T00:00:00Z", created_at="2026-12-20T00:00:00Z")
            db.add_all([old_camp, new_camp])

            old_t = ThreatRecord(
                id="thr-old", campaign_id="camp-old", analysis_id="anl-old",
                timestamp="2026-12-21T00:00:00Z",  # recent timestamp
                created_at="2025-01-01T00:00:00Z",  # expired created_at (authoritative)
                url="https://old.invalid", domain="old.invalid", status="High Risk", threat_score=85,
                website_identity="Old", attack_type="Phishing", reason="old"
            )
            new_t = ThreatRecord(
                id="thr-new", campaign_id="camp-new", analysis_id="anl-new",
                timestamp="2025-01-01T00:00:00Z",  # old timestamp
                created_at="2026-12-20T00:00:00Z",  # recent created_at (authoritative)
                url="https://new.invalid", domain="new.invalid", status="High Risk", threat_score=85,
                website_identity="New", attack_type="Phishing", reason="new"
            )
            db.add_all([old_t, new_t])
            db.flush()

            db.add_all([
                ThreatEvidence(threat_id="thr-old", ai_summary="s", reason="r"),
                ThreatIOC(threat_id="thr-old", domain="old.invalid", tld="invalid", domain_length=11, website_identity="Old", attack_type="Phishing", risk_category="High", fingerprint="fp-old"),
                ThreatScoreBreakdown(threat_id="thr-old", total_score=85),
                ThreatTag(threat_id="thr-old", tag="phish"),
                ThreatTimeline(threat_id="thr-old", campaign_id="camp-old", event_type="Detected", description="old"),
                ThreatEvidence(threat_id="thr-new", ai_summary="s", reason="r"),
                ThreatTag(threat_id="thr-new", tag="phish"),
            ])
            db.commit()

    def tearDown(self):
        self.engine.dispose()
        self._td.cleanup()

    def test_days_less_than_one_rejected(self):
        with self.assertRaises(ValueError):
            rc.compute_cutoff_iso(0)

    def test_dry_run_deletes_nothing(self):
        now = datetime(2026, 12, 22, tzinfo=timezone.utc)
        res = rc.run_retention_cleanup(self.db_url, retention_days=90, execute=False, now_utc=now)
        self.assertEqual(res["mode"], "dry-run")
        self.assertEqual(res["would_delete"]["threat_records"], 1)
        self.assertEqual(res["would_delete"]["campaigns"], 1)
        with self.Session() as db:
            self.assertEqual(db.query(ThreatRecord).count(), 2)
            self.assertEqual(db.query(Campaign).count(), 2)

    def test_execute_deletes_only_expired_child_first(self):
        now = datetime(2026, 12, 22, tzinfo=timezone.utc)
        res = rc.run_retention_cleanup(self.db_url, retention_days=90, execute=True, now_utc=now)
        self.assertEqual(res["mode"], "execute")
        self.assertEqual(res["deleted"]["threat_records"], 1)
        self.assertEqual(res["deleted"]["campaigns"], 1)
        self.assertEqual(res["deleted"]["threat_evidence"], 1)
        self.assertEqual(res["deleted"]["threat_iocs"], 1)
        self.assertEqual(res["deleted"]["threat_score_breakdowns"], 1)
        self.assertEqual(res["deleted"]["threat_tags"], 1)
        self.assertEqual(res["deleted"]["threat_timelines"], 1)
        with self.Session() as db:
            self.assertEqual([r.id for r in db.query(ThreatRecord).all()], ["thr-new"])
            self.assertEqual([c.id for c in db.query(Campaign).all()], ["camp-new"])

    def test_blocks_accidental_full_table_wipe(self):
        now = datetime(2030, 1, 1, tzinfo=timezone.utc)
        with self.assertRaises(RuntimeError) as ctx:
            rc.run_retention_cleanup(self.db_url, retention_days=30, execute=True, now_utc=now)
        self.assertIn("SAFETY ABORT", str(ctx.exception))
        with self.Session() as db:
            self.assertEqual(db.query(ThreatRecord).count(), 2)

    def test_campaign_safety_edge_cases(self):
        now = datetime(2026, 12, 22, tzinfo=timezone.utc)
        with self.Session() as db:
            # 1. Campaign with old created_at & old last_seen, BUT linked to a RETAINED threat -> MUST KEEP
            mixed_camp = Campaign(
                id="camp-mixed", name="Mixed Camp", target_brand="Mixed", attack_type="Phishing",
                first_seen="2025-01-01T00:00:00Z", last_seen="2025-01-01T00:00:00Z", created_at="2025-01-01T00:00:00Z"
            )
            # 2. Genuinely orphaned inactive campaign (0 threats, old dates) -> ELIGIBLE
            orphan_camp = Campaign(
                id="camp-orphan", name="Orphan Camp", target_brand="Orphan", attack_type="Phishing",
                first_seen="2025-01-01T00:00:00Z", last_seen="2025-01-01T00:00:00Z", created_at="2025-01-01T00:00:00Z"
            )
            # 3. Orphaned campaign newer than cutoff -> MUST KEEP
            fresh_orphan = Campaign(
                id="camp-fresh-orphan", name="Fresh Orphan", target_brand="Fresh", attack_type="Phishing",
                first_seen="2026-12-20T00:00:00Z", last_seen="2026-12-20T00:00:00Z", created_at="2026-12-20T00:00:00Z"
            )
            db.add_all([mixed_camp, orphan_camp, fresh_orphan])
            db.add(ThreatRecord(
                id="thr-mixed-retained", campaign_id="camp-mixed", analysis_id="anl-mixed",
                timestamp="2025-01-01T00:00:00Z", created_at="2026-12-21T00:00:00Z",
                url="https://mixed.invalid", domain="mixed.invalid", status="High Risk", threat_score=85,
                website_identity="Mixed", attack_type="Phishing", reason="mixed"
            ))
            # Make camp-old explicitly old created_at too
            old_camp = db.query(Campaign).filter_by(id="camp-old").first()
            old_camp.created_at = "2025-01-01T00:00:00Z"
            new_camp = db.query(Campaign).filter_by(id="camp-new").first()
            new_camp.created_at = "2026-12-20T00:00:00Z"
            db.commit()

        res = rc.run_retention_cleanup(self.db_url, retention_days=90, execute=True, now_utc=now)
        self.assertEqual(res["deleted"]["threat_records"], 1)  # only thr-old
        self.assertEqual(res["deleted"]["campaigns"], 2)  # camp-old & camp-orphan only
        with self.Session() as db:
            remaining_camp_ids = sorted(c.id for c in db.query(Campaign).all())
            self.assertEqual(remaining_camp_ids, ["camp-fresh-orphan", "camp-mixed", "camp-new"])


if __name__ == "__main__":
    unittest.main()
