import time
import hashlib
import json
import asyncio
from typing import Dict, Any, List
from models.response import AnalyzeResponse

from ml.feature_extractor import extract_url_features
from ml.ml_inference_service import MLInferenceService

# Heuristics Pipeline Rules
from engine.rules.rule_01_normalization import Rule01Normalization
from engine.rules.rule_02_psl_parsing import Rule02PSLParsing
from engine.rules.rule_03_brand_intelligence import Rule03BrandIntelligence
from engine.rules.rule_04_typosquatting import Rule04Typosquatting
from engine.rules.rule_05_homograph import Rule05Homograph
from engine.rules.rule_06_subdomain_impersonation import Rule06SubdomainImpersonation
from engine.rules.rule_07_path_impersonation import Rule07PathImpersonation
from engine.rules.rule_08_query_abuse import Rule08QueryAbuse
from engine.rules.rule_09_credential_keywords import Rule09CredentialKeywords
from engine.rules.rule_10_structure import Rule10Structure
from engine.rules.rule_11_entropy import Rule11Entropy
from engine.rules.rule_12_numeric_abuse import Rule12NumericAbuse
from engine.rules.rule_13_ip_address import Rule13IPAddress
from engine.rules.rule_14_username_trick import Rule14UsernameTrick
from engine.rules.rule_15_non_standard_ports import Rule15NonStandardPorts
from engine.rules.rule_16_suspicious_files import Rule16SuspiciousFiles
from engine.rules.rule_17_high_risk_tld import Rule17HighRiskTLD
from engine.rules.rule_18_dom_forms import Rule18DOMForms
from engine.rules.rule_19_javascript_indicators import Rule19JavaScriptIndicators
from engine.rules.rule_20_external_intel import Rule20ExternalIntel
from engine.rules.rule_21_browser_interstitial import Rule21BrowserSecurityInterstitial
from engine.rules.rule_22_redirect_chain import Rule22RedirectChainAnalysis

# Advanced VIGILO v4.1 Rules
from engine.rules.rule_23_official_domain import Rule23OfficialDomainValidation
from engine.rules.rule_24_brand_relationship import Rule24BrandRelationship
from engine.rules.rule_25_multi_signal import Rule25MultiSignalRequirement
from engine.rules.rule_26_contextual_keyword import Rule26ContextualKeywordAnalysis
from engine.rules.rule_27_domain_age import Rule27DomainAgeReputation
from engine.rules.rule_28_redirect_consistency import Rule28RedirectConsistency
from engine.rules.rule_29_page_identity import Rule29PageIdentityConsistency
from engine.rules.rule_30_credential_destination import Rule30CredentialDestination
from engine.rules.rule_31_brand_distance import Rule31BrandDomainDistance
from engine.rules.rule_32_url_anomaly import Rule32UrlStructuralAnomaly
from engine.rules.rule_33_external_priority import Rule33ExternalIntelPriority
from engine.rules.rule_34_domain_age_anomaly import Rule34DomainAgeAnomaly
from engine.rules.rule_35_asn_reputation import Rule35ASNReputation
from engine.rules.rule_36_hosting_correlation import Rule36HostingClusterCorrelation
from engine.rules.rule_37_cert_anomaly import Rule37CertificateAnomaly
from engine.rules.rule_38_redirect_brand_shift import Rule38RedirectBrandShift
from engine.rules.rule_39_form_mismatch import Rule39FormDestinationMismatch
from engine.rules.rule_40_page_identity_mismatch import Rule40PageIdentityMismatch

from engine.destination_intelligence import DestinationIntelligenceEngine
from engine.domain_reputation_service import DomainReputationService
from engine.content_intelligence import ContentIntelligenceEngine
from engine.legitimacy_engine import LegitimacyEngine
from engine.ai_explanation_generator import AIExplanationGenerator
from services.brand_database import OFFICIAL_BRAND_DOMAINS

TRUSTED_DOMAIN_ALLOWLIST = {
    "google.com", "huggingface.co", "microsoft.com", "microsoftonline.com", "office.com", "office365.com",
    "live.com", "paypal.com", "amazon.com", "apple.com", "github.com", "vercel.com", "cloudflare.com",
    "sbi.co.in", "hdfcbank.com", "passportindia.gov.in", "gov.in", "gov.uk"
}

class ThreatFusionEngine:
    def __init__(self):
        self.rules = [
            Rule01Normalization(),
            Rule02PSLParsing(),
            Rule03BrandIntelligence(),
            Rule04Typosquatting(),
            Rule05Homograph(),
            Rule06SubdomainImpersonation(),
            Rule07PathImpersonation(),
            Rule08QueryAbuse(),
            Rule09CredentialKeywords(),
            Rule10Structure(),
            Rule11Entropy(),
            Rule12NumericAbuse(),
            Rule13IPAddress(),
            Rule14UsernameTrick(),
            Rule15NonStandardPorts(),
            Rule16SuspiciousFiles(),
            Rule17HighRiskTLD(),
            Rule18DOMForms(),
            Rule19JavaScriptIndicators(),
            Rule20ExternalIntel(),
            Rule21BrowserSecurityInterstitial(),
            Rule22RedirectChainAnalysis(),
            
            # v4.1 Rules
            Rule23OfficialDomainValidation(),
            Rule24BrandRelationship(),
            Rule25MultiSignalRequirement(),
            Rule26ContextualKeywordAnalysis(),
            Rule27DomainAgeReputation(),
            Rule28RedirectConsistency(),
            Rule29PageIdentityConsistency(),
            Rule30CredentialDestination(),
            Rule31BrandDomainDistance(),
            Rule32UrlStructuralAnomaly(),
            Rule33ExternalIntelPriority(),
            Rule34DomainAgeAnomaly(),
            Rule35ASNReputation(),
            Rule36HostingClusterCorrelation(),
            Rule37CertificateAnomaly(),
            Rule38RedirectBrandShift(),
            Rule39FormDestinationMismatch(),
            Rule40PageIdentityMismatch()
        ]

    def analyze(self, raw_url: str, html_content: str = None, dom_title: str = None, dom_text: str = None) -> AnalyzeResponse:
        t0 = time.time()
        
        # 1. Technical Destination Intelligence (DNS, HTTP Status, TLS, Redirect Chain)
        dest_intel = DestinationIntelligenceEngine.analyze_destination(raw_url)

        payload: Dict[str, Any] = {
            "raw_url": raw_url,
            "html_content": html_content,
            "dom_title": dom_title,
            "dom_text": dom_text,
            "destination_intel": dest_intel
        }

        matched_rules = []
        all_rule_results = []
        analysis_trace = []
        
        # 2. Run Pipeline Heuristic Rules
        for rule in self.rules:
            payload["has_threat_context"] = any(r.rule_id in ["RULE_03", "RULE_06", "RULE_07", "RULE_08", "RULE_09", "RULE_13"] for r in matched_rules)
            res = rule.evaluate(payload)
            all_rule_results.append(res)
            
            if res.rule_id == "RULE_01":
                payload["normalized_url"] = res.details.get("normalized_url", raw_url)
            elif res.rule_id == "RULE_02":
                payload["psl"] = res.details

            analysis_trace.append({
                "stage": res.rule_name,
                "status": "MATCH" if res.matched else ("PASS" if res.rule_id in ["RULE_01", "RULE_02"] else "NO_MATCH"),
                "result": res.evidence
            })

            if res.matched:
                matched_rules.append(res)

        psl = payload.get("psl", {})
        registered_domain = psl.get("registered_domain", raw_url.split("/")[0]).lower()
        subdomain = psl.get("subdomain", "")
        tld = psl.get("tld", "")
        hostname = psl.get("hostname", "")

        # 3. Domain Reputation Intelligence
        rep_intel = DomainReputationService.evaluate_reputation(registered_domain, hostname, tld)

        # 4. Content & DOM Intelligence
        content_intel = ContentIntelligenceEngine.analyze_content(dom_title, dom_text, registered_domain)

        # 5. Legitimacy Engine Integration (Positive Evidence)
        legitimacy = LegitimacyEngine.evaluate_legitimacy(payload, matched_rules)

        # 6. Deduplication & Brand Alignment logic
        brand_signals = [r for r in matched_rules if r.rule_id in ["RULE_03", "RULE_06", "RULE_07", "RULE_24", "RULE_29", "RULE_31", "RULE_38"]]
        brand_dedup_weight = 0
        brand_reasons = []
        detected_brand = "Unrecognized Entity"

        if brand_signals:
            brand_signals.sort(key=lambda x: x.weight, reverse=True)
            top_brand_signal = brand_signals[0]
            
            is_official_match = False
            for r in brand_signals:
                if r.details and r.details.get("relationship") == "OFFICIAL":
                    is_official_match = True
                    break
            
            if is_official_match:
                brand_dedup_weight = 0
            else:
                brand_dedup_weight = top_brand_signal.weight
                brand_reasons.append(top_brand_signal.evidence)

            brand_rule = next((r for r in brand_signals if r.details and "brand" in r.details), None)
            if brand_rule:
                detected_brand = brand_rule.details.get("brand", "Unrecognized Entity")
            elif content_intel.get("detected_brand_impersonation"):
                detected_brand = content_intel["detected_brand_impersonation"]

        # Run ML Prediction using VIGILO v4.3.2 XGBoost model
        try:
            url_features = extract_url_features(raw_url)
            ml_signal = MLInferenceService().predict(url_features)
        except Exception as e:
            print(f"[ThreatFusionEngine] ML inference failed: {e}")
            ml_signal = {
                "enabled": False,
                "status": "UNAVAILABLE",
                "model_version": "v4.3.2",
                "phishing_probability": 0.0,
                "prediction": "legitimate",
                "threshold": 0.25,
                "top_features": []
            }
            url_features = {}

        # 7. Apply Legitimacy Gate
        is_allowlisted = registered_domain in TRUSTED_DOMAIN_ALLOWLIST or legitimacy["is_official"]

        rule_21_match = next((r for r in matched_rules if r.rule_id == "RULE_21"), None)

        technical_status = dest_intel.get("technical_status", "Reachable")
        connection_security = dest_intel.get("connection_security", "HTTPS Secure")
        reputation_status = rep_intel.get("reputation_status", "Clean Reputation")

        score_breakdown = []
        applied_matched_rules = []

        # Extract features for Stage 2 Fusion decision logic
        official_domain    = int(url_features.get("official_domain_match", 0))
        official_subdomain = int(url_features.get("official_subdomain_match", 0))
        auth_official      = int(url_features.get("auth_path_on_official_domain", 0))

        domain_ev = 0
        if url_features.get("is_domain_ip", 0) == 1:
            domain_ev = 1
        if url_features.get("punycode_detected", 0) == 1:
            domain_ev = 1
        if url_features.get("domain_hyphen_count", 0) >= 3:
            domain_ev = 1
        if url_features.get("phishing_keyword_in_domain", 0) == 1:
            domain_ev = 1

        brand_ev = 0
        if url_features.get("brand_impersonation_in_domain", 0) == 1 and not official_domain:
            brand_ev = 1
        if url_features.get("brand_impersonation_in_subdomain", 0) == 1 and not official_subdomain:
            brand_ev = 1

        homograph_ev = 0
        if url_features.get("homograph_detected", 0) == 1:
            homograph_ev = 1

        path_ev = 0
        if url_features.get("credential_keyword_in_path", 0) == 1:
            path_ev = 1
        if url_features.get("brand_keyword_in_path", 0) == 1 and not official_domain:
            path_ev = 1

        query_ev = 0
        if url_features.get("redirect_parameter_in_query", 0) == 1:
            query_ev = 1
        if url_features.get("external_url_parameter_in_query", 0) == 1:
            query_ev = 1
        if url_features.get("brand_keyword_in_query", 0) == 1 and not official_domain:
            query_ev = 1

        n_corroborating = domain_ev + brand_ev + homograph_ev + path_ev + query_ev

        # Conflicting brand impersonation overrides official domain legitimacy (e.g. google.com.example.org)
        brand_impersonation_detected = (url_features.get("brand_impersonation_in_domain", 0) == 1) or (url_features.get("brand_impersonation_in_subdomain", 0) == 1)
        strong_contradictory = (official_domain == 1) and not brand_impersonation_detected

        p_phish = ml_signal["phishing_probability"]
        threshold = ml_signal["threshold"]

        # Run Phase 13 Decision Rules
        if strong_contradictory and auth_official:
            state = "SAFE"
        elif strong_contradictory and n_corroborating == 0:
            state = "SAFE"
        elif strong_contradictory and n_corroborating >= 1:
            state = "SUSPICIOUS" if p_phish >= 0.50 else "SAFE"
        else:
            # ABSOLUTE SAFETY FLOOR & FUSION
            if p_phish >= 0.90:
                state = "HIGH_RISK"
            elif p_phish >= 0.80:
                state = "HIGH_RISK" if n_corroborating >= 1 else "SUSPICIOUS"
            elif p_phish >= 0.50:
                state = "HIGH_RISK" if n_corroborating >= 1 else "SUSPICIOUS"
            elif p_phish >= 0.35:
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

        # Elevate state based on content threat intelligence if not verified safe official domain
        if not (strong_contradictory and auth_official) and not (strong_contradictory and n_corroborating == 0):
            if content_intel.get("has_fake_captcha") or content_intel.get("has_malware_download"):
                state = "HIGH_RISK"
            elif content_intel.get("has_credential_form") or content_intel.get("has_financial_form"):
                if state == "SAFE":
                    state = "SUSPICIOUS"

        # Overwrite legitimacy gate if allowlisted is evaluated
        if is_allowlisted and state == "SAFE":
            legitimacy["is_legitimate"] = True

        reasoning_summary = ""

        # Map to total score and final verdict fields
        if rule_21_match:
            threat_status = "Critical"
            overall_status = "Critical"
            total_score = 100
            category = "Browser Security Warning"
            sub_category = "Upstream Security Interstitial"
            attack_type = "Browser Security Warning Interstitial"
            website_identity = rule_21_match.details.get("vendor", "Upstream Security Provider")
            score_breakdown.append({
                "factor": "Upstream Security Interstitial Detection",
                "weight": 100,
                "evidence": rule_21_match.evidence
            })
            reasoning_summary = "Upstream security provider has flagged this destination as deceptive or unsafe."
        elif (not dest_intel.get("reachable", True) or dest_intel.get("dns_status") in ["NXDOMAIN", "TIMEOUT", "FAILED"]) and state not in ["HIGH_RISK", "CRITICAL", "SUSPICIOUS"]:
            # DNS Failure / Unreachable Handling (for safe / low-risk sites only)
            technical_status = dest_intel.get("technical_status", "Unreachable / DNS Failure")
            connection_security = "Unable to Verify"
            reputation_status = "Unverified"
            
            threat_status = "Unverified"
            overall_status = "UNVERIFIED"
            total_score = 15
            category = "Unreachable Destination"
            sub_category = "DNS Resolution Failure"
            attack_type = "Unverified Destination"
            website_identity = "Unverified Destination"
            reasoning_summary = f"Vigilo could not resolve DNS for '{hostname}'. Destination is unreachable and cannot be verified as trustworthy."
        else:
            # Build Heuristics Score Breakdown
            for r in matched_rules:
                if r.rule_id not in ["RULE_03", "RULE_06", "RULE_07", "RULE_24", "RULE_29", "RULE_31", "RULE_38"]:
                    score_breakdown.append({
                        "factor": r.rule_name,
                        "weight": r.weight,
                        "evidence": r.evidence
                    })
                    applied_matched_rules.append(r.to_dict())

            if brand_dedup_weight > 0:
                score_breakdown.append({
                    "factor": "Brand Impersonation & Similarity (Deduplicated)",
                    "weight": brand_dedup_weight,
                    "evidence": " | ".join(brand_reasons)
                })

            # Add ML prediction contribution to score breakdown
            ml_score = int(round(p_phish * 100))
            if ml_score > 0:
                score_breakdown.append({
                    "factor": "VIGILO ML Phishing Prediction (ML_STRUCTURAL_SIGNAL)",
                    "weight": ml_score,
                    "evidence": f"XGBoost model predicted phishing probability of {p_phish:.4f} (Threshold: {threshold})"
                })

            # Fetch DOM/Content threat signals
            content_score = content_intel.get("threat_score", 0)
            if content_score > 0:
                score_breakdown.append({
                    "factor": "DOM & Content Analysis",
                    "weight": content_score,
                    "evidence": " | ".join(content_intel.get("signals", []))
                })

            # Overwrite statuses from state
            if state == "CRITICAL":
                threat_status = "Critical"
                overall_status = "Critical"
                total_score = max(90, min(100, int(round(p_phish * 100))))
            elif state == "HIGH_RISK":
                threat_status = "High Risk"
                overall_status = "High Risk"
                total_score = max(75, min(89, int(round(p_phish * 100))))
            elif state == "SUSPICIOUS":
                threat_status = "Suspicious"
                overall_status = "Suspicious"
                total_score = max(40, min(74, int(round(p_phish * 100))))
            elif state == "SAFE":
                threat_status = "Safe"
                overall_status = "Safe"
                total_score = max(0, min(15, int(round(p_phish * 100))))
            else:
                threat_status = "Low Risk"
                overall_status = "Low Risk"
                total_score = max(20, min(39, int(round(p_phish * 100))))

            if state == "SAFE":
                category = "Legitimate Domain"
                if dest_intel.get("scheme", "http").lower() == "http":
                    sub_category = "Unencrypted HTTP Site"
                elif strong_contradictory:
                    sub_category = "Verified Official Domain"
                else:
                    sub_category = "Clean Domain"
                attack_type = "None"
            else:
                category = "Credential Phishing" if (path_ev == 1 or content_intel.get("has_credential_form") or any(r.rule_id in ["RULE_09", "RULE_18"] for r in matched_rules)) else "Brand Deception"
                sub_category = "Subdomain Impersonation" if brand_impersonation_detected else "Deceptive Portal"
                attack_type = "Credential Harvesting" if category == "Credential Phishing" else "Deceptive Brand Reference"
            website_identity = detected_brand if detected_brand != "Unrecognized Entity" else registered_domain.split(".")[0].capitalize()
            reasoning_summary = f"This domain '{registered_domain}' was classified as {overall_status} (Threat Score: {total_score}/100). Evidential signals detected: {n_corroborating} corroborating threat signals. ML Probability: {p_phish:.4f}."

        # Multi-Signal Confidence Calibration
        # Confidence represents agreement between ML and Threat Heuristics
        is_ml_phish = p_phish >= threshold
        has_threat_signals = n_corroborating >= 1
        
        if is_ml_phish and has_threat_signals:
            confidence = min(98, 85 + 4 * n_corroborating)
            confidence_level = "High"
        elif not is_ml_phish and not has_threat_signals:
            confidence = 95
            confidence_level = "High"
        else:
            confidence = 65
            confidence_level = "Medium"
            
        if strong_contradictory and state == "SAFE":
            confidence = 98
            confidence_level = "High"

        duration_ms = round((time.time() - t0) * 1000, 2)
        fingerprint_input = f"{registered_domain}:{overall_status}:{total_score}:{category}"
        threat_fingerprint = hashlib.sha256(fingerprint_input.encode()).hexdigest()[:16]
        analysis_id = f"anl_v432_{hashlib.md5(raw_url.encode()).hexdigest()[:12]}"

        ioc_payload = {
            "registered_domain": registered_domain,
            "subdomain": subdomain,
            "tld": tld,
            "hostname": hostname,
            "brand": website_identity,
            "fingerprint": threat_fingerprint,
            "matched_rules_count": len(matched_rules)
        }

        why_blocked = (
            []
            if overall_status == "Safe"
            else ([r.evidence for r in matched_rules if r.weight > 0] if matched_rules else [reasoning_summary])
        )
        now_str = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        threat_timeline = [
            {"event": "Navigation Intercepted", "actor": "Browser Protection Engine", "timestamp": now_str},
            {"event": "Technical DNS & TLS Check", "actor": "Destination Intelligence v4.3.2", "timestamp": now_str},
            {"event": "Machine Learning Inference", "actor": "Vigilo ML v4.3.2", "timestamp": now_str},
            {"event": "Evidence Threat Fusion", "actor": "ThreatFusionEngine", "timestamp": now_str},
            {"event": f"Verdict Rendered ({overall_status} - Score: {total_score})", "actor": "Vigilo Core", "timestamp": now_str}
        ]

        partial_response = {
            "url": raw_url,
            "status": overall_status,
            "threat_score": total_score,
            "confidence": confidence,
            "confidence_level": confidence_level,
            "website_identity": website_identity,
            "category": category,
            "sub_category": sub_category,
            "connection_security": connection_security,
            "transport_protocol": dest_intel.get("scheme", "http").upper(),
            "structured_evidence": {"matched_rules": applied_matched_rules or [r.to_dict() for r in matched_rules], "execution_time_ms": duration_ms, "ml_signal": ml_signal},
            "ioc": ioc_payload
        }
        ai_exp = AIExplanationGenerator.generate(partial_response)

        transport_proto = dest_intel.get("scheme", "http").upper()
        if overall_status == "Safe":
            final_reason = (
                f"No phishing or brand-impersonation indicators confirmed for {registered_domain}. "
                f"Transport: {transport_proto} ({connection_security})."
            )
        else:
            final_reason = f"Vigilo Decision Engine evaluated {registered_domain} across all rules. Legitimacy: {legitimacy['is_legitimate']}."

        return AnalyzeResponse(
            analysis_id=analysis_id,
            timestamp=now_str,
            url=raw_url,
            status=overall_status,
            threat_score=total_score,
            confidence=confidence,
            confidence_level=confidence_level,
            website_identity=website_identity,
            attack_type=attack_type,
            category=category,
            sub_category=sub_category,
            reason=final_reason,
            risk_reasoning_summary=ai_exp["ai_explanation_summary"],
            information_at_risk=ai_exp["information_at_risk_details"]["items"],
            why_blocked=why_blocked,
            recommended_action=ai_exp["dynamic_recommendations"][0] if ai_exp["dynamic_recommendations"] else "Direct browser to official portal.",
            score_breakdown=score_breakdown,
            structured_evidence={"matched_rules": applied_matched_rules or [r.to_dict() for r in matched_rules], "execution_time_ms": duration_ms, "legitimacy": legitimacy, "ml_signal": ml_signal},
            ioc=ioc_payload,
            technical_status=technical_status,
            connection_security=connection_security,
            reputation_status=reputation_status,
            threat_status=threat_status,
            overall_status=overall_status,
            transport_protocol=dest_intel.get("scheme", "http").upper(),
            tls_status=dest_intel.get("tls_status", "Disabled"),
            security_reason=dest_intel.get("error_reason") or reasoning_summary or "Technical analysis completed.",
            dns_details={
                "dns_status": dest_intel.get("dns_status"),
                "ip_addresses": dest_intel.get("ip_addresses"),
                "reachable": dest_intel.get("reachable")
            },
            redirect_chain=dest_intel.get("redirect_chain"),
            content_intel=content_intel,
            ai_explanation=ai_exp,
            engine_version="4.3.2",
            feature_schema="4.3.2",
            brand_db_version="2026.08",
            threat_timeline=threat_timeline,
            ml_signal=ml_signal
        )
