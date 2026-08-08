# VIGILO v4.3.2 -- Validation Report

> Generated: 2026-08-08T14:50:19Z | Final Verdict: **NOT READY**

---

## Executive Summary

| Problem | v4.3.1 | v4.3.2 | Change |
|---|---|---|---|
| HTTPS phishing recall | 0.8592 | 0.8464 | -> unchanged / v regressed |
| Stage 2 new FNs introduced | 49 | 40 | v improved |
| Stage 2 FPs corrected | 8 | 17 | -- |
| ML>=0.90 suppressed | 9 | 2 | v improved |

---

## 1. Positive Class Convention (Fixed)

| Term | Value |
|---|---|
| dataset label 0 | phishing -> y=1 (positive) |
| dataset label 1 | legitimate -> y=0 (negative) |
| y_prob | XGBClassifier.predict_proba()[:,1] = P(phishing) |

---

## 2. Stage 1 Full Confusion Matrix

Artifact: `vigilo_phishing_xgb.json` | Features: 45 | Threshold: 0.70

| | Predicted Phishing | Predicted Legit |
|---|---|---|
| **Actual Phishing** | TP = 6326 | FN = 277 |
| **Actual Legit**    | FP = 20 | TN = 13487 |

- Accuracy  = **0.9852** | Precision = **0.9968** | Recall = **0.9580**
- FPR = **0.0015** | FNR = **0.0420** | F1 = **0.9771**

---

## 3. Stage 2 Full Confusion Matrix

| | Predicted Phishing | Predicted Legit |
|---|---|---|
| **Actual Phishing** | TP = 6303 | FN = 300 |
| **Actual Legit**    | FP = 39 | TN = 13468 |

- Accuracy  = **0.9831** | Precision = **0.9939** | Recall = **0.9546**
- FPR = **0.0029** | FNR = **0.0454** | F1 = **0.9738**

### Stage 1 -> Stage 2 Telemetry

| Event | Count |
|---|---|
| Total samples | 20110 |
| Decisions changed | 110 |
| Stage-1 FPs corrected (good) | 17 |
| Stage-1 FNs corrected (good) | 17 |
| New FPs introduced (bad) | 36 |
| New FNs introduced (bad) | 40 |
| ML>=0.90 suppressed (critical) | 2 |

> [!WARNING]
> Stage 2 introduced 40 new FNs vs correcting 17 FPs -- corroboration is net-negative for safety.

---

## 4. HTTPS Phishing Hardening

### Augmentation Applied (training only)

| Metric | Value |
|---|---|
| HTTP phishing samples augmented to HTTPS | 33002 |
| Augmentation ratio | 0.22 |
| Used augmented training for final model | True |

### HTTPS Phishing Benchmark (holdout, n=1953)

| Stage | TP | FN | Recall | FNR | Precision |
|---|---|---|---|---|---|
| Stage 1 | 1676 | 277 | 0.8582 | 0.1418 | 1.0000 |
| Stage 2 | 1653 | 300 | 0.8464 | 0.1536 | 1.0000 |

### HTTP Phishing Benchmark (holdout, n=4650)

| Stage | TP | FN | Recall | FNR |
|---|---|---|---|---|
| Stage 2 | 4650 | 0 | 1.0000 | 0.0000 |

---

## 5. Hard-Negative Legitimate Performance

| Stage | TN | FP | FPR |
|---|---|---|---|
| Stage 2 | 2342 | 4 | 0.0017 |

---

## 6. Official Domain Performance

| Stage | TN | FP | FPR |
|---|---|---|---|
| Stage 2 | 0 | 0 | 0.0000 |

---

## 7. 5-Model Ablation Study

| Model | Feats | Aug | Overall Acc | Overall Rec | Overall FPR | HTTPS Phish Rec | HTTPS Phish FNR |
|---|---|---|---|---|---|---|---|
| Model A -- Baseline (all features) | 45 | False | 0.9849 | 0.9543 | 0.0001 | 0.8454 | 0.1546 |
| Model B -- No is_https | 44 | False | 0.8232 | 0.4663 | 0.0023 | 0.8648 | 0.1352 |
| Model C -- HTTPS Phishing Oversampled | 45 | True | 0.9845 | 0.9617 | 0.0044 | 0.8705 | 0.1295 |
| Model D -- HTTPS feature regularized | 45 | False | 0.9849 | 0.9543 | 0.0001 | 0.8454 | 0.1546 |
| Model E -- Structural + Brand + Intel | 41 | False | 0.8235 | 0.4678 | 0.0026 | 0.8658 | 0.1342 |


---

## 8. Threshold Sweep (Validation Only)

| Threshold | Accuracy | Precision | Recall | F1 | FPR | FNR |
|---|---|---|---|---|---|---|
| 0.10 | 0.6115 | 0.5678 | 0.9977 | 0.7237 | 0.7905 | 0.0023 |
| 0.15 | 0.7117 | 0.6397 | 0.9952 | 0.7788 | 0.5832 | 0.0048 |
| 0.20 | 0.9096 | 0.8561 | 0.9889 | 0.9177 | 0.1730 | 0.0111 |
| 0.25 | 0.9420 | 0.9074 | 0.9870 | 0.9455 | 0.1049 | 0.0130 |
| 0.30 | 0.9626 | 0.9445 | 0.9845 | 0.9641 | 0.0602 | 0.0155 |
| 0.35 | 0.9734 | 0.9650 | 0.9835 | 0.9741 | 0.0372 | 0.0165 |
| 0.40 | 0.9810 | 0.9824 | 0.9804 | 0.9814 | 0.0183 | 0.0196 |
| 0.45 | 0.9839 | 0.9901 | 0.9781 | 0.9841 | 0.0102 | 0.0219 |
| 0.50 | 0.9844 | 0.9921 | 0.9772 | 0.9846 | 0.0081 | 0.0228 |
| 0.55 | 0.9859 | 0.9958 | 0.9765 | 0.9861 | 0.0043 | 0.0235 |
| 0.60 | 0.9845 | 0.9968 | 0.9727 | 0.9846 | 0.0032 | 0.0273 |
| 0.65 | 0.9843 | 0.9971 | 0.9721 | 0.9844 | 0.0029 | 0.0279 |
| 0.70 **selected** | 0.9832 | 0.9986 | 0.9683 | 0.9833 | 0.0014 | 0.0317 |
| 0.75 | 0.9813 | 0.9992 | 0.9641 | 0.9813 | 0.0008 | 0.0359 |
| 0.80 | 0.9735 | 0.9996 | 0.9484 | 0.9733 | 0.0004 | 0.0516 |
| 0.85 | 0.9657 | 0.9999 | 0.9327 | 0.9652 | 0.0001 | 0.0673 |
| 0.90 | 0.9482 | 1.0000 | 0.8984 | 0.9465 | 0.0000 | 0.1016 |


---

## 9. Calibration Curve (Validation)

| Bucket | Count | Actual Phish Rate | Avg Pred Prob |
|---|---|---|---|
| 0.0-0.1 | 3865 | 0.0111 | 0.0558 |
| 0.1-0.2 | 11432 | 0.0147 | 0.1620 |
| 0.2-0.3 | 2140 | 0.0388 | 0.2443 |
| 0.3-0.4 | 842 | 0.0926 | 0.3478 |
| 0.4-0.5 | 248 | 0.2460 | 0.4341 |
| 0.5-0.6 | 173 | 0.4913 | 0.5442 |
| 0.6-0.7 | 117 | 0.7094 | 0.6748 |
| 0.7-0.8 | 397 | 0.9547 | 0.7691 |
| 0.8-0.9 | 955 | 0.9927 | 0.8622 |
| 0.9-1.0 | 17055 | 1.0000 | 0.9905 |


---

## 10. Regression Verification Matrix

| URL | Category | Expected | Actual Block | ML Prob | State | Signals | Result |
|---|---|---|---|---|---|---|---|
| `https://google.com` | safe_official | 0 | 0 | 0.184 | **SAFE** | none | PASS |
| `https://github.com` | safe_official | 0 | 0 | 0.195 | **SAFE** | none | PASS |
| `https://github.com/login` | safe_official_auth | 0 | 0 | 0.998 | **SAFE** | none | PASS |
| `https://paypal.com` | safe_official | 0 | 0 | 0.306 | **SAFE** | phishing_keyword_in_domain | PASS |
| `https://paypal.com/login` | safe_official_auth | 0 | 0 | 0.999 | **SAFE** | phishing_keyword_in_domain | PASS |
| `https://ollama.com` | safe_official | 0 | 0 | 0.184 | **SAFE** | none | PASS |
| `https://ollama.com/pricing` | safe_official | 0 | 0 | 0.998 | **SUSPICIOUS** | none | PASS |
| `https://microsoft.com/account` | safe_official_auth | 0 | 0 | 0.998 | **SAFE** | none | PASS |
| `https://google.com/accounts` | safe_official_auth | 0 | 0 | 0.998 | **SAFE** | none | PASS |
| `https://passportindia.gov.in` | safe_gov | 0 | 0 | 0.070 | **SAFE** | none | PASS |
| `http://example.com` | safe_http | 0 | 0 | 0.999 | **SUSPICIOUS** | none | PASS |
| `https://g00gle-security-update.xyz` | phishing_typosquat | 1 | 1 | 0.983 | **HIGH_RISK** | phishing_keyword_in_domain, brand_impersonation_in_domain | PASS |
| `https://google.com.example.org` | phishing_brand_impersonation | 1 | 1 | 0.997 | **HIGH_RISK** | brand_impersonation_in_subdomain | PASS |
| `http://sbi-kyc-update-portal.online` | phishing_kyc | 1 | 1 | 0.999 | **HIGH_RISK** | many_hyphens, phishing_keyword_in_domain, brand_impersonation_in_domain | PASS |
| `https://secure-document-share-login.xyz` | phishing_credential | 1 | 1 | 0.699 | **HIGH_RISK** | many_hyphens, phishing_keyword_in_domain | PASS |
| `https://paypal-security-update.com` | phishing_brand | 1 | 1 | 0.691 | **HIGH_RISK** | phishing_keyword_in_domain, brand_impersonation_in_domain | PASS |
| `https://paypa1-update.com` | phishing_lookalike | 1 | 1 | 0.958 | **HIGH_RISK** | phishing_keyword_in_domain, brand_impersonation_in_domain | PASS |


**Regression: 17/17 PASS**

---

## 11. Acceptance Gate

| Check | Required | Actual | Result |
|---|---|---|---|
| accuracy  | >= 0.99  | 0.9831         | FAIL |
| precision | >= 0.98  | 0.9939        | PASS |
| recall    | >= 0.98  | 0.9546           | FAIL |
| f1        | >= 0.98  | 0.9738               | FAIL |
| fpr       | <= 0.02  | 0.0029              | PASS |
| fnr       | <= 0.02  | 0.0454              | FAIL |
| https_phish_recall | >= 0.98 | 0.8464 | FAIL |
| official_domain_fpr | = 0.00 | 0.0000 | PASS |
| stage2_fn_not_worse | FN_new <= FP_corrected | 40 <= 17 | FAIL |
| regression_100pct | 17/17 | 17/17 | PASS |


---

## FINAL VERDICT: **NOT READY**

One or more acceptance criteria failed. See gate table above. Production integration remains blocked.
