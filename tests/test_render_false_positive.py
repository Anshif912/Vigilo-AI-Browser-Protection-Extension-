import os
import sys
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BACKEND_DIR = os.path.join(REPO_ROOT, "backend")
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from engine.fusion_engine import ThreatFusionEngine  # noqa: E402


class TestRenderFalsePositive(unittest.TestCase):
    def setUp(self):
        self.engine = ThreatFusionEngine()

    def test_legitimate_render_dashboard_project_url(self):
        r = self.engine.analyze("https://dashboard.render.com/project/example")
        self.assertEqual(r.status, "Safe")
        self.assertEqual(r.overall_status, "Safe")
        self.assertEqual(r.attack_type, "None")
        self.assertEqual(r.category, "Legitimate Domain")
        self.assertEqual(r.why_blocked, [])
        self.assertNotIn("close this browser tab", r.recommended_action.lower())
        self.assertEqual(r.confidence_level, "High")

    def test_legitimate_render_root_and_www(self):
        for url in ("https://render.com", "https://www.render.com"):
            r = self.engine.analyze(url)
            self.assertEqual(r.status, "Safe", f"Expected Safe for {url}, got {r.status}")
            self.assertEqual(r.attack_type, "None")
            self.assertNotIn("close this browser tab", r.recommended_action.lower())

    def test_legitimate_provider_subdomain_unusual_path(self):
        r = self.engine.analyze("https://dashboard.render.com/project/prj-c1234567890abcdef/env/srv-0987654321")
        self.assertEqual(r.status, "Safe")
        self.assertNotIn("close this browser tab", r.recommended_action.lower())

    def test_render_impersonation_domains_remain_flagged(self):
        for url in (
            "https://render-login-example.com",
            "https://render-security.example.invalid",
            "https://r3nder-dashboard.xyz",
        ):
            r = self.engine.analyze(url)
            self.assertIn(r.status, ("Suspicious", "High Risk", "Critical"), f"Expected threat for {url}, got {r.status}")
            self.assertNotEqual(r.attack_type, "None")

    def test_onrender_user_hosting_is_not_blanket_allowlisted(self):
        r = self.engine.analyze("https://paypal-secure-login.onrender.com/verify")
        self.assertIn(r.status, ("Suspicious", "High Risk", "Critical"))


if __name__ == "__main__":
    unittest.main()
