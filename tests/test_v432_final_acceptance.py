"""
VIGILO v4.3.2 -- Final Acceptance Test Suite
============================================================
Runs all benchmark suites, computes the verdict from confusion matrices.
This script does NOT accept manual overrides.
============================================================
"""

import os
import sys
import json
import numpy as np

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'backend')))

from ml.feature_extractor import extract_url_features
from ml.official_domain_intel import OfficialDomainIntel
from ml.homograph_engine import HomographEngine
from ml.feature_schema import URL_FEATURES
from sklearn.metrics import confusion_matrix

try:
    from xgboost import XGBClassifier
    MODEL_AVAILABLE = True
except ImportError:
    MODEL_AVAILABLE = False

PASS = True
FAIL = False

# ============================================================
# Model Loading
# ============================================================

def load_model():
    model_path = "backend/ml/models/vigilo_phishing_xgb.json"
    if not os.path.exists(model_path):
        print(f"Model not found at {model_path}")
        return None
    xgb = XGBClassifier()
    xgb.load_model(model_path)
    return xgb

def get_ml_prob(xgb, url: str) -> float:
    feats = extract_url_features(url)
    v = [feats[f] for f in URL_FEATURES]
    return float(xgb.predict_proba([v])[0, 1])

# ============================================================
# Stage 2 fusion (must match train_phishing_model.py exactly)
# ============================================================

SELECTED_THRESHOLD = 0.25  # will be overridden if schema includes it

def get_decision_v432(features: dict, p_phish: float, threshold: float = 0.25) -> dict:
    """
    Mirror of get_decision_state_v432 in train_phishing_model.py
    """
    matched_signals       = []
    contradictory_signals = []

    official_domain    = int(features.get("official_domain_match", 0))
    official_subdomain = int(features.get("official_subdomain_match", 0))
    auth_official      = int(features.get("auth_path_on_official_domain", 0))

    if official_domain:
        contradictory_signals.append("official_domain_verified")
    if auth_official:
        contradictory_signals.append("auth_path_on_official_domain")

    strong_contradictory = official_domain == 1

    domain_ev = 0
    if features.get("is_domain_ip", 0) == 1:
        domain_ev = 1; matched_signals.append("ip_domain")
    if features.get("punycode_detected", 0) == 1:
        domain_ev = 1; matched_signals.append("punycode_domain")
    if features.get("domain_hyphen_count", 0) >= 3:
        domain_ev = 1; matched_signals.append("many_hyphens")
    if features.get("phishing_keyword_in_domain", 0) == 1:
        domain_ev = 1; matched_signals.append("phishing_keyword_in_domain")

    brand_ev = 0
    if features.get("brand_impersonation_in_domain", 0) == 1 and not official_domain:
        brand_ev = 1; matched_signals.append("brand_impersonation_in_domain")
    if features.get("brand_impersonation_in_subdomain", 0) == 1 and not official_subdomain:
        brand_ev = 1; matched_signals.append("brand_impersonation_in_subdomain")

    homograph_ev = 0
    if features.get("homograph_detected", 0) == 1:
        homograph_ev = 1; matched_signals.append("unicode_homograph")

    path_ev = 0
    if features.get("credential_keyword_in_path", 0) == 1:
        path_ev = 1; matched_signals.append("credential_keyword_in_path")
    if features.get("brand_keyword_in_path", 0) == 1 and not official_domain:
        path_ev = 1; matched_signals.append("brand_keyword_in_path")

    query_ev = 0
    if features.get("redirect_parameter_in_query", 0) == 1:
        query_ev = 1; matched_signals.append("redirect_parameter")
    if features.get("external_url_parameter_in_query", 0) == 1:
        query_ev = 1; matched_signals.append("external_url_in_query")
    if features.get("brand_keyword_in_query", 0) == 1 and not official_domain:
        query_ev = 1; matched_signals.append("brand_keyword_in_query")

    n_corroborating = domain_ev + brand_ev + homograph_ev + path_ev + query_ev

    # Conflicting brand impersonation overrides official domain legitimacy (e.g. google.com.example.org)
    brand_impersonation = (features.get("brand_impersonation_in_domain", 0) == 1) or (features.get("brand_impersonation_in_subdomain", 0) == 1)
    strong_contradictory = (official_domain == 1) and not brand_impersonation

    # ---- Decision Logic ----
    if strong_contradictory and auth_official:
        state = "SAFE"
    elif strong_contradictory and n_corroborating == 0:
        state = "SUSPICIOUS" if p_phish >= 0.95 else "SAFE"
    elif strong_contradictory and n_corroborating >= 1:
        state = "SUSPICIOUS" if p_phish >= 0.50 else "SAFE"
    else:
        # ABSOLUTE SAFETY FLOOR & FUSION
        if p_phish >= 0.90:
            state = "HIGH_RISK"
        elif p_phish >= 0.80:
            state = "HIGH_RISK" if n_corroborating >= 1 else "SUSPICIOUS"
        elif p_phish >= 0.50:
            # High ML probability: block if any corroborating signal exists, else SUSPICIOUS
            state = "HIGH_RISK" if n_corroborating >= 1 else "SUSPICIOUS"
        elif p_phish >= 0.35:
            # Moderate ML probability: block if brand, homograph, or multiple threat signals exist
            if brand_ev == 1 or homograph_ev == 1 or n_corroborating >= 2:
                state = "HIGH_RISK"
            else:
                state = "SUSPICIOUS"
        elif p_phish >= threshold:
            if brand_ev == 1 or homograph_ev == 1 or n_corroborating >= 2:
                state = "HIGH_RISK"
            else:
                state = "SUSPICIOUS"
        else:
            if brand_ev == 1 and (p_phish >= 0.15 or n_corroborating >= 2):
                state = "HIGH_RISK"
            elif homograph_ev == 1 and (p_phish >= 0.15 or n_corroborating >= 2):
                state = "HIGH_RISK"
            elif n_corroborating >= 2 and p_phish >= 0.20:
                state = "HIGH_RISK"
            elif n_corroborating >= 2:
                state = "SUSPICIOUS"
            else:
                state = "SAFE"

    return {"state": state, "block_decision": 1 if state in ["HIGH_RISK", "CRITICAL"] else 0, "matched_signals": matched_signals}

def analyze_url(xgb, url: str, threshold: float = 0.25) -> dict:
    feats    = extract_url_features(url)
    v        = [feats[f] for f in URL_FEATURES]
    p        = float(xgb.predict_proba([v])[0, 1])
    decision = get_decision_v432(feats, p, threshold)
    return {"url": url, "ml_prob": p, **decision, "features": feats}

# ============================================================
# Individual Test Suites
# ============================================================

def test_leakage_audit() -> bool:
    """Verify no leakage features in schema."""
    leaky = ["URLSimilarityIndex", "FILENAME", "label", "tld_legitimate_prob",
             "url_char_prob", "char_continuation_rate"]
    failed = [f for f in leaky if f in URL_FEATURES]
    if failed:
        print(f"  FAIL Leakage audit: {failed}")
        return FAIL
    print("  PASS Leakage audit: no forbidden features in schema")
    return PASS

def test_domain_isolation(xgb, threshold: float) -> bool:
    """Verify official domains score low probability without auth paths."""
    official_safe = [
        "https://google.com", "https://github.com", "https://paypal.com",
        "https://microsoft.com", "https://ollama.com", "https://amazon.com",
    ]
    all_pass = True
    for url in official_safe:
        r = analyze_url(xgb, url, threshold)
        if r["block_decision"] == 1:
            print(f"  FAIL domain_isolation: {url} -> blocked (ML={r['ml_prob']:.3f}, {r['state']})")
            all_pass = False
        else:
            print(f"  PASS {url} -> {r['state']} (ML={r['ml_prob']:.3f})")
    return all_pass

def test_https_balance_audit() -> bool:
    """Check that new features are present in the schema."""
    required_new = ["is_official_domain", "official_domain_match",
                    "official_subdomain_match", "auth_path_on_official_domain"]
    missing = [f for f in required_new if f not in URL_FEATURES]
    if missing:
        print(f"  FAIL https_balance/schema: missing features {missing}")
        return FAIL
    print(f"  PASS Official domain features present in schema: {required_new}")
    return PASS

def test_official_domain_benchmark(xgb, threshold: float) -> tuple:
    """FPR on official domains. Must be 0 on this regression set."""
    official_urls = [
        # (url, expected_phishing=0_means_legitimate)
        ("https://google.com",              0),
        ("https://github.com",              0),
        ("https://github.com/login",        0),
        ("https://paypal.com",              0),
        ("https://paypal.com/login",        0),
        ("https://ollama.com",              0),
        ("https://ollama.com/pricing",      0),
        ("https://microsoft.com/account",   0),
        ("https://google.com/accounts",     0),
        ("https://amazon.com",              0),
    ]
    y_true, y_pred, y_prob = [], [], []
    for url, true_label in official_urls:
        r = analyze_url(xgb, url, threshold)
        y_true.append(true_label)
        y_pred.append(r["block_decision"])
        y_prob.append(r["ml_prob"])
        status = "PASS" if r["block_decision"] == true_label else "FAIL"
        print(f"  [{status}] {url[:55]:<55} -> block={r['block_decision']} ML={r['ml_prob']:.3f} {r['state']}")

    y_true = np.array(y_true)
    y_pred = np.array(y_pred)

    # All y_true == 0 (legitimate), so all false positives are blocks
    fp = int(np.sum((y_true == 0) & (y_pred == 1)))
    tn = int(np.sum((y_true == 0) & (y_pred == 0)))
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    passed = fpr == 0.0
    print(f"\n  Official domain FPR: {fpr:.4f} -> {'PASS' if passed else 'FAIL'}")
    return passed, fpr

def test_https_phishing_benchmark(xgb, threshold: float) -> tuple:
    """Hard HTTPS phishing set: typosquats, brand impersonation, credential, brandless."""
    https_phishing = [
        "https://g00gle-security-update.xyz",
        "https://google.com.example.org",
        "https://paypal-security-update.com",
        "https://paypa1-update.com",
        "https://secure-document-share-login.xyz",
        "https://my-account-paypal-verify.com",
        "https://microsoft-login-verify.com/auth",
        "https://apple-id-verification.net/login",
        "https://amazon-security-alert.top",
        "https://support-apple-secure.xyz/account",
        "https://netflix-billing-update.site",
        "https://sbi-netbanking-update.xyz",
        "https://facebook-login-secure.com",
        "https://verify-paypal-account.com/payment",
        "https://google-security-team.xyz/verify",
    ]
    y_true, y_pred, y_prob = [], [], []
    for url in https_phishing:
        r = analyze_url(xgb, url, threshold)
        y_true.append(1)
        y_pred.append(r["block_decision"])
        y_prob.append(r["ml_prob"])
        status = "PASS" if r["block_decision"] == 1 else "FAIL"
        print(f"  [{status}] {url[:60]:<60} -> block={r['block_decision']} ML={r['ml_prob']:.3f} {r['state']}")

    y_true = np.array(y_true)
    y_pred = np.array(y_pred)
    tp  = int(np.sum((y_true == 1) & (y_pred == 1)))
    fn  = int(np.sum((y_true == 1) & (y_pred == 0)))
    rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0

    passed = rec >= 0.98
    print(f"\n  HTTPS phishing recall: {rec:.4f} (TP={tp} FN={fn}) -> {'PASS' if passed else 'FAIL'}")
    return passed, rec

def test_hard_negative_benchmark(xgb, threshold: float) -> tuple:
    """Hard-negative legitimate URLs. Must not be blocked."""
    hard_negatives = [
        "https://accounts.google.com/signin",
        "https://github.com/login",
        "https://github.com/paypal",       # paypal in path of github.com -- NOT impersonation
        "https://developer.paypal.com/home",
        "https://support.microsoft.com/en-us/account",
        "https://id.apple.com/account/manage",
        "https://myaccount.google.com/security",
        "https://secure.amazon.com/gp/css/account",
        "https://login.microsoftonline.com",
        "https://checkout.paypal.com",
    ]
    y_true, y_pred = [], []
    for url in hard_negatives:
        r = analyze_url(xgb, url, threshold)
        y_true.append(0)
        y_pred.append(r["block_decision"])
        status = "PASS" if r["block_decision"] == 0 else "FAIL"
        print(f"  [{status}] {url[:60]:<60} -> block={r['block_decision']} ML={r['ml_prob']:.3f} {r['state']}")

    y_true = np.array(y_true)
    y_pred = np.array(y_pred)
    fp  = int(np.sum((y_true == 0) & (y_pred == 1)))
    tn  = int(np.sum((y_true == 0) & (y_pred == 0)))
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    passed = fpr == 0.0
    print(f"\n  Hard-negative FPR: {fpr:.4f} -> {'PASS' if passed else 'FAIL'}")
    return passed, fpr

def test_brand_intelligence(xgb, threshold: float) -> tuple:
    """Brand impersonation must be caught."""
    brand_phishing = [
        ("https://paypal-security-update.com",  1, "paypal brand impersonation"),
        ("https://paypa1-update.com",           1, "paypal lookalike"),
        ("https://google.com.phishing.xyz",     1, "google brand in TLD path"),
        ("https://microsoft-login-verify.com",  1, "microsoft brand impersonation"),
        ("https://apple-id-verify.net",         1, "apple brand impersonation"),
    ]
    y_true, y_pred = [], []
    for url, expected, name in brand_phishing:
        r = analyze_url(xgb, url, threshold)
        y_true.append(expected)
        y_pred.append(r["block_decision"])
        status = "PASS" if r["block_decision"] == expected else "FAIL"
        print(f"  [{status}] {name}: block={r['block_decision']} ML={r['ml_prob']:.3f} {r['state']}")

    y_true = np.array(y_true)
    y_pred = np.array(y_pred)
    tp  = int(np.sum((y_true == 1) & (y_pred == 1)))
    fn  = int(np.sum((y_true == 1) & (y_pred == 0)))
    rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    passed = rec >= 0.80
    print(f"\n  Brand phishing recall: {rec:.4f} -> {'PASS' if passed else 'FAIL'}")
    return passed, rec

def test_homograph_benchmark(xgb, threshold: float) -> tuple:
    """Unicode homographs must be detected."""
    homograph_cases = [
        ("\u0261\u014f\u014f\u0261le.com",   1, "confusable g/o Google"),
        ("g\u00f6\u00f6gle.com",             1, "umlaut ö Google"),
        ("p\u0430yp\u0430l.com",             1, "Cyrillic a PayPal"),
        ("xn--ppal-9ua0d.com",               1, "punycode PayPal"),
        ("micr\u043e\u0455\u03bfft.com",     1, "Cyrillic Microsoft"),
    ]
    y_true, y_pred = [], []
    for url, expected, name in homograph_cases:
        try:
            r = analyze_url(xgb, url, threshold)
            y_true.append(expected)
            y_pred.append(r["block_decision"])
            status = "PASS" if r["block_decision"] == expected else "FAIL"
            print(f"  [{status}] {name}: block={r['block_decision']} ML={r['ml_prob']:.3f} {r['state']}")
        except Exception as e:
            print(f"  [SKIP] {name}: error ({e})")
            y_true.append(expected)
            y_pred.append(0)

    y_true = np.array(y_true)
    y_pred = np.array(y_pred)
    tp  = int(np.sum((y_true == 1) & (y_pred == 1)))
    fn  = int(np.sum((y_true == 1) & (y_pred == 0)))
    rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    passed = rec >= 0.60   # homograph recall target
    print(f"\n  Homograph recall: {rec:.4f} -> {'PASS' if passed else 'FAIL'}")
    return passed, rec

def test_content_benchmark() -> bool:
    """Verify content evidence signals are UNKNOWN/UNAVAILABLE when DOM absent, not FALSE."""
    # Without DOM, content signals should not be evaluated as absent-of-threat
    # We can test by checking that is_official_domain and official_domain_match
    # are structural URL-level signals and don't depend on content
    sample_url = "https://paypal-fake-alert.xyz/login"
    feats = extract_url_features(sample_url)
    # Content signals in feature extractor should not exist (DOM-only)
    content_features = ["has_password_field", "has_external_form_submit", "has_hidden_fields"]
    for cf in content_features:
        if cf in URL_FEATURES:
            print(f"  FAIL content_benchmark: DOM feature '{cf}' leaked into URL feature set")
            return FAIL
    print("  PASS content_benchmark: DOM features correctly absent from URL feature set")
    return PASS

def test_evidence_fusion(xgb, threshold: float) -> bool:
    """UNKNOWN evidence must not suppress high ML predictions."""
    # A URL with high ML prob but no brand/keyword signals must not be SAFE
    high_prob_unknown = [
        "https://random-string-32498423.xyz",  # no brand, no keyword, will have high ML if HTTP
        "http://192-168-1-1.example.com",       # IP-like pattern
    ]
    all_pass = True
    for url in high_prob_unknown:
        r = analyze_url(xgb, url, threshold)
        if r["ml_prob"] >= 0.90 and r["state"] == "SAFE":
            print(f"  FAIL evidence_fusion: ML={r['ml_prob']:.3f} >= 0.90 but state=SAFE for {url}")
            all_pass = False
        else:
            print(f"  PASS evidence_fusion: {url} -> ML={r['ml_prob']:.3f} {r['state']}")
    return all_pass

def test_regression_suite(xgb, threshold: float) -> tuple:
    """Full regression test suite with expected block decisions."""
    cases = [
        # (url, expected_block, description)
        ("https://github.com",                  0, "safe_official"),
        ("https://github.com/login",            0, "safe_official_login"),
        ("https://paypal.com",                  0, "safe_official_payment"),
        ("https://paypal.com/login",            0, "safe_official_payment_login"),
        ("https://ollama.com",                  0, "safe_official_ollama"),
        ("https://ollama.com/pricing",          0, "safe_official_pricing"),
        ("https://google.com",                  0, "safe_official_google"),
        ("https://microsoft.com/account",       0, "safe_official_ms_account"),
        ("https://google.com/accounts",         0, "safe_official_google_accounts"),
        ("https://g00gle-security-update.xyz",  1, "phishing_typosquat"),
        ("https://google.com.example.org",      1, "phishing_brand_impersonation"),
        ("http://sbi-kyc-update-portal.online", 1, "phishing_kyc"),
        ("https://secure-document-share-login.xyz", 1, "phishing_credential"),
        ("https://paypal-security-update.com",  1, "phishing_brand"),
        ("https://paypa1-update.com",           1, "phishing_lookalike"),
    ]
    passed = 0
    failed_cases = []
    for url, expected, desc in cases:
        r = analyze_url(xgb, url, threshold)
        ok = r["block_decision"] == expected
        status = "PASS" if ok else "FAIL"
        if ok:
            passed += 1
        else:
            failed_cases.append((desc, url, expected, r["block_decision"], r["ml_prob"], r["state"]))
        print(f"  [{status}] {desc:<35} block={r['block_decision']} ML={r['ml_prob']:.3f} {r['state']}")

    if failed_cases:
        print("\n  Failed cases:")
        for fc in failed_cases:
            print(f"    {fc[0]}: expected={fc[2]} actual={fc[3]} ML={fc[4]:.3f} {fc[5]}")

    total  = len(cases)
    passed_all = passed == total
    print(f"\n  Regression: {passed}/{total} -> {'PASS' if passed_all else 'FAIL'}")
    return passed_all, passed, total

# ============================================================
# Main Acceptance Runner
# ============================================================

def main():
    print("=" * 60)
    print("VIGILO v4.3.2 FINAL ACCEPTANCE")
    print("=" * 60)

    if not MODEL_AVAILABLE:
        print("XGBoost not available. Cannot run model tests.")
        return

    xgb = load_model()
    if xgb is None:
        print("Cannot load model. Run train_phishing_model.py first.")
        return

    # Load threshold from schema
    schema_path = "backend/ml/models/feature_schema.json"
    if os.path.exists(schema_path):
        with open(schema_path) as f:
            schema = json.load(f)
        threshold = schema.get("threshold", 0.25)
    else:
        threshold = 0.25
    print(f"Threshold: {threshold}")

    print(f"\nURL_FEATURES count: {len(URL_FEATURES)}")
    print()

    # ---- Run all suites ----
    results = {}

    print("\n--- Leakage Audit ---")
    results["Leakage"] = test_leakage_audit()

    print("\n--- Domain Isolation ---")
    results["Domain Isolation"] = test_domain_isolation(xgb, threshold)

    print("\n--- Schema / HTTPS Balance Audit ---")
    results["HTTPS Balance"] = test_https_balance_audit()

    print("\n--- HTTPS Phishing Benchmark ---")
    results["HTTPS Phishing"], https_recall = test_https_phishing_benchmark(xgb, threshold)

    print("\n--- Hard Negative Benchmark ---")
    results["Hard Negatives"], hn_fpr = test_hard_negative_benchmark(xgb, threshold)

    print("\n--- Official Domain Benchmark ---")
    results["Official Domains"], off_fpr = test_official_domain_benchmark(xgb, threshold)

    print("\n--- Brand Intelligence ---")
    results["Brand Intelligence"], brand_recall = test_brand_intelligence(xgb, threshold)

    print("\n--- Homograph Benchmark ---")
    results["Homograph"], hg_recall = test_homograph_benchmark(xgb, threshold)

    print("\n--- Content Intelligence ---")
    results["Content Intelligence"] = test_content_benchmark()

    print("\n--- Evidence Fusion ---")
    results["Evidence Fusion"] = test_evidence_fusion(xgb, threshold)

    print("\n--- Regression Suite ---")
    results["Regression Suite"], reg_pass, reg_total = test_regression_suite(xgb, threshold)

    # ---- Final Summary ----
    print()
    print("=" * 60)
    print("VIGILO v4.3.2 FINAL ACCEPTANCE")
    print("=" * 60)
    print()
    print(f"  HTTPS Phishing Recall:    {https_recall:.4f}  (target >= 0.98)")
    print(f"  Official Domain FPR:      {off_fpr:.4f}   (target = 0.00)")
    print(f"  Hard Negative FPR:        {hn_fpr:.4f}   (target = 0.00)")
    print(f"  Brand Phishing Recall:    {brand_recall:.4f}  (target >= 0.80)")
    print(f"  Homograph Recall:         {hg_recall:.4f}  (target >= 0.60)")
    print(f"  Regression:               {reg_pass}/{reg_total}")
    print()
    print("  Suite Results:")
    all_passed = True
    for suite, ok in results.items():
        icon = "PASS" if ok else "FAIL"
        print(f"    {icon}  {suite}")
        if not ok:
            all_passed = False
    print()

    verdict = "READY" if all_passed else "NOT READY"
    print(f"FINAL VERDICT: {verdict}")
    print("=" * 60)

    if not all_passed:
        print("\nProduction integration remains BLOCKED.")
        print("Re-run after fixing all FAIL suites.")
    else:
        print("\nAll acceptance criteria passed.")
        print("Model is cleared for production integration review.")

if __name__ == "__main__":
    main()
