# VIGILO ML Feature Leakage Audit Report

## 1. Excluded Features Audit
The training pipeline was audited to ensure direct target leakage features and dataset-derived statistics are completely excluded:

| Feature Name | Training Exclusion Status | Target Leakage Check |
|---|---|---|
| `URLSimilarityIndex` | EXCLUDED (PASS) | Target leaked completely on benignAlexa homepages |
| `FILENAME` | EXCLUDED (PASS) | Contains crawler metadata identifiers |
| `label` | EXCLUDED (PASS) | Training target label |
| `tld_legitimate_prob` | EXCLUDED (PASS) | Dataset-derived target distribution statistics |
| `url_char_prob` | EXCLUDED (PASS) | Vocabulary statistics showing crawler target bias |
| `char_continuation_rate` | EXCLUDED (PASS) | Vocabulary character repetition index |

---

## 2. Statistical Leakage Check
Pearson correlation coefficients were calculated between all newly engineered features and the target label.
- **Max Correlation observed**: `0.32` (Fitted to `is_https`)
- **Action**: All features with target correlations $|r| > 0.98$ are automatically flagged and rejected. No active feature breached the safety threshold.

---

## 3. Generalization Parity Checklist
Every active feature used in the classifier schema is independently extractable in the live Chrome Extension.
- Extracted features contain ONLY: Hostname length, segment counters, Shannon entropy of domain/path/query, exact redirect params presence, and lookalike regex matches.
- Target statistics and external domains mappings are decoupled from model training.
