# VIGILO v4.3 Multi-Signal Architecture

This document maps the v4.3 production-candidate modular phishing intelligence structure.

## 1. Decoupled Evidence Layers
We separate technical parameters into independent pipelines:
- **ML_STRUCTURAL**: structural XGBoost score (without target-correlated leaks).
- **DOMAIN**: length, count, Unicode IDN visual lookalikes, punycode flags.
- **BRAND**: semantic lookalike distances, brand position and mismatch verification.
- **PATH & QUERY**: credential keywords, external parameter exfiltration queries.
- **CONTENT**: DOM login fields, external form destinations, download lures.
- **INFRASTRUCTURE**: DNS, active TLS mismatches, redirect chains.

---

## 2. Decision State Machine
Risk scoring maps to:
- **SAFE**: sufficient positive brand/legitimacy evidence and zero threat indicators.
- **LOW_RISK**: minor structural anomalies, no brand impersonation or harvesting parameters.
- **SUSPICIOUS**: borderline risk metrics, uncorroborated isolated signals.
- **HIGH_RISK**: corroborated multi-signal threat evidence.
- **CRITICAL**: confirmed threat indicators (e.g. browser interstitials, direct brand redirects).
- **UNVERIFIED**: DNS failures, timeout, unreachable status.
