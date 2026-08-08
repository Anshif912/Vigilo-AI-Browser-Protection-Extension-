# VIGILO v4.3 Feature Leakage Audit Report

## 1. Safety Excluded Features Check
The feature schema was strictly audited and verified to ensure zero target-derived statistics or leakage identifiers:

| Feature Name | Status | Resolution |
|---|---|---|
| `URLSimilarityIndex` | EXCLUDED (PASS) | Target leaked on clean domains |
| `FILENAME` | EXCLUDED (PASS) | Dataset identifier |
| `label` | EXCLUDED (PASS) | Phishing training label |
| `tld_legitimate_prob` | EXCLUDED (PASS) | Target distribution dataset bias |
| `url_char_prob` | EXCLUDED (PASS) | Vocab crawl bias |
| `char_continuation_rate` | EXCLUDED (PASS) | Vocab crawl bias |

---

## 2. Parity Checklist
Every active feature used by Model A and Model D can be computed in real-time within the Vigilo Chrome Extension.
- Extracted features do not require external lookup databases or target distributions.
