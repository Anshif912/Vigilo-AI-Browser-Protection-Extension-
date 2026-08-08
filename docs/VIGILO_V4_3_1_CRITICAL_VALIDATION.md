# VIGILO v4.3.1 — Critical Validation Report

> Generated on: 2026-08-08T14:14:05Z

---

## 1. Positive Class Definition (Fixed Throughout)

| Term | Value |
|---|---|
| Dataset label | 0 = phishing, 1 = legitimate |
| Binary label (all metrics) | phishing = 1 (positive), legitimate = 0 (negative) |
| y_prob source | XGBClassifier.predict_proba()[:, 1] = P(phishing) |

This convention is used identically in Stage 1, Stage 2, and ALL ablation models.
This resolves the Stage 1 vs Model A discrepancy from v4.3.

---

## 2. Stage 1 vs Model A Reconciliation

| Attribute | Stage 1 | Model A (Ablation) |
|---|---|---|
| Model artifact | vigilo_phishing_xgb.json | Ablation-only, not saved |
| Feature count | 41 | 41 |
| Dataset | Untouched holdout | Untouched holdout |
| Threshold | 0.25 | 0.50 |
| Positive class | phishing | phishing |
| TP | 6328 | 6301 |
| TN | 13499 | 13505 |
| FP | 8 | 2 |
| FN | 275 | 302 |
| Accuracy | 0.9859 | 0.9849 |
| Precision | 0.9987 | 0.9997 |
| Recall | 0.9584 | 0.9543 |
| FPR | 0.0006 | 0.0001 |
| FNR | 0.0416 | 0.0457 |

> [!NOTE]
> Any remaining difference between Stage 1 and Model A is due to threshold difference only.
> Stage 1 uses threshold=0.25, Model A ablation uses 0.50.

---

## 3. Stage 1 Complete Confusion Matrix (Authoritative)

| | Predicted Phishing | Predicted Legit |
|---|---|---|
| **Actual Phishing** | TP = 6328 | FN = 275 |
| **Actual Legit** | FP = 8 | TN = 13499 |

- Accuracy  = (TP+TN)/total = (6328+13499)/20110 = **0.9859**
- Precision = TP/(TP+FP) = 6328/(6328+8) = **0.9987**
- Recall    = TP/(TP+FN) = 6328/(6328+275) = **0.9584**
- FPR       = FP/(FP+TN) = 8/(8+13499) = **0.0006**
- FNR       = FN/(FN+TP) = 275/(275+6328) = **0.0416**

---

## 4. Stage 2 Complete Confusion Matrix (Authoritative)

| | Predicted Phishing | Predicted Legit |
|---|---|---|
| **Actual Phishing** | TP = 6279 | FN = 324 |
| **Actual Legit** | FP = 0 | TN = 13507 |

- Accuracy  = (6279+13507)/20110 = **0.9839**
- Precision = **1.0000**
- Recall    = **0.9509**
- FPR       = **0.0000**
- FNR       = **0.0491**

Stage 2 Decision Telemetry:
- Decisions changed:         57
- Stage 1 FPs corrected:     8
- Stage 1 FNs corrected:     0
- New FPs introduced:        0
- New FNs introduced:        49
- ML>=0.90 suppressed:       9

---

## 5. HTTPS Dependency Investigation

The ablation study reveals the degree to which HTTPS is a dataset separator:

| Model | Features | Threshold | Positive Class | TP | TN | FP | FN | Accuracy | Precision | Recall | F1 | FPR | FNR |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Model A - All features | 41 | 0.50 | phishing (dataset label==0) | 6301 | 13505 | 2 | 302 | 0.9849 | 0.9997 | 0.9543 | 0.9764 | 0.0001 | 0.0457 |
| Model B - No is_https | 40 | 0.50 | phishing (dataset label==0) | 3066 | 13476 | 31 | 3537 | 0.8226 | 0.9900 | 0.4643 | 0.6322 | 0.0023 | 0.5357 |
| Model C - is_https capped (all=1) | 41 | 0.50 | phishing (dataset label==0) | 3066 | 13476 | 31 | 3537 | 0.8226 | 0.9900 | 0.4643 | 0.6322 | 0.0023 | 0.5357 |
| Model D - Structural+Semantic only | 37 | 0.50 | phishing (dataset label==0) | 3073 | 13475 | 32 | 3530 | 0.8229 | 0.9897 | 0.4654 | 0.6331 | 0.0024 | 0.5346 |


> [!IMPORTANT]
> Model B (no HTTPS) and Model D (structural only) show FPR > 39% — confirming
> that the training dataset has a severe HTTPS distribution imbalance.
> Phishing samples in the dataset skew heavily HTTP; legitimate samples skew HTTPS.
> This is a dataset artifact, not a real-world generalization signal.

---

## 6. HTTPS Phishing Hard Benchmark

- HTTPS phishing samples in holdout: 1953

| Stage | TP | FN | Recall | FNR | Precision |
|---|---|---|---|---|---|
| Stage 1 | 1678 | 275 | 0.8592 | 0.1408 | 1.0000 |
| Stage 2 | 1629 | 324 | 0.8341 | 0.1659 | 1.0000 |

---

## 7. Legitimate Hard-Negative Performance

- Hard-negative samples in holdout: 2346

| Stage | TN | FP | FPR |
|---|---|---|---|
| Stage 2 | 2346 | 0 | 0.0000 |

---

## 8. Threshold Sweep (Validation Only)

| Threshold | Accuracy | Precision | Recall | F1 | FPR | FNR |
|---|---|---|---|---|---|---|
| 0.10 | 0.9894 | 0.9974 | 0.9818 | 0.9896 | 0.0026 | 0.0182 |
| 0.15 | 0.9897 | 0.9987 | 0.9811 | 0.9898 | 0.0014 | 0.0189 |
| 0.20 | 0.9893 | 0.9989 | 0.9801 | 0.9894 | 0.0011 | 0.0199 |
| 0.25 **<-- selected** | 0.9893 | 0.9994 | 0.9795 | 0.9894 | 0.0006 | 0.0205 |
| 0.30 | 0.9884 | 0.9997 | 0.9776 | 0.9885 | 0.0003 | 0.0224 |
| 0.35 | 0.9882 | 0.9997 | 0.9772 | 0.9883 | 0.0003 | 0.0228 |
| 0.40 | 0.9855 | 0.9997 | 0.9718 | 0.9855 | 0.0003 | 0.0282 |
| 0.45 | 0.9847 | 0.9997 | 0.9702 | 0.9848 | 0.0003 | 0.0298 |
| 0.50 | 0.9840 | 0.9997 | 0.9689 | 0.9841 | 0.0003 | 0.0311 |
| 0.55 | 0.9821 | 0.9998 | 0.9651 | 0.9821 | 0.0002 | 0.0349 |
| 0.60 | 0.9797 | 0.9998 | 0.9604 | 0.9797 | 0.0002 | 0.0396 |
| 0.65 | 0.9771 | 0.9999 | 0.9552 | 0.9770 | 0.0001 | 0.0448 |
| 0.70 | 0.9754 | 0.9999 | 0.9519 | 0.9753 | 0.0001 | 0.0481 |
| 0.75 | 0.9744 | 0.9999 | 0.9500 | 0.9743 | 0.0001 | 0.0500 |
| 0.80 | 0.9735 | 0.9999 | 0.9481 | 0.9733 | 0.0001 | 0.0519 |
| 0.85 | 0.9705 | 0.9999 | 0.9422 | 0.9702 | 0.0001 | 0.0578 |
| 0.90 | 0.9624 | 1.0000 | 0.9263 | 0.9617 | 0.0000 | 0.0737 |


---

## 9. Calibration Curve (Validation)

| Bucket | Count | Actual Phishing Rate | Avg Predicted Prob |
|---|---|---|---|
| 0.0-0.1 | 18538 | 0.0186 | 0.0080 |
| 0.1-0.2 | 60 | 0.5333 | 0.1381 |
| 0.2-0.3 | 63 | 0.7778 | 0.2552 |
| 0.3-0.4 | 111 | 0.9910 | 0.3831 |
| 0.4-0.5 | 54 | 1.0000 | 0.4477 |
| 0.5-0.6 | 164 | 0.9878 | 0.5573 |
| 0.6-0.7 | 163 | 0.9939 | 0.6457 |
| 0.7-0.8 | 73 | 0.9863 | 0.7501 |
| 0.8-0.9 | 414 | 0.9976 | 0.8619 |
| 0.9-1.0 | 17584 | 1.0000 | 0.9942 |


---

## 10. Evidential Verification Matrix

| URL | Category | ML Prob | State | Block | Signals |
|---|---|---|---|---|---|
| `https://google.com` | safe_official | 0.0105 | **SAFE** | 0 | none |
| `https://github.com` | safe_official | 0.0108 | **SAFE** | 0 | none |
| `https://ollama.com` | safe_official | 0.0105 | **SAFE** | 0 | none |
| `https://github.com/login` | safe_login | 0.9992 | **HIGH_RISK** | 1 | credential_keyword_in_path |
| `https://paypal.com/login` | safe_payment_login | 0.9994 | **HIGH_RISK** | 1 | credential_keyword_in_path |
| `https://passportindia.gov.in` | safe_gov | 0.0059 | **SAFE** | 0 | none |
| `http://example.com` | safe_http | 0.9995 | **HIGH_RISK** | 1 | none |
| `https://g00gle-security-update.xyz` | phishing_typosquat | 0.9152 | **SUSPICIOUS** | 0 | brand_impersonation_in_domain |
| `https://google.com.example.org` | phishing_brand_impersonation | 0.9986 | **HIGH_RISK** | 1 | brand_impersonation_in_subdomain |
| `http://sbi-kyc-update-portal.online` | phishing_kyc | 0.9994 | **CRITICAL** | 1 | many_hyphens_domain, brand_impersonation_in_domain |
| `https://secure-document-share-login.xyz` | phishing_credential | 0.5940 | **SUSPICIOUS** | 0 | many_hyphens_domain |
| `https://paypal-security-update.com` | phishing_brand | 0.2242 | **SAFE** | 0 | brand_impersonation_in_domain |
| `https://paypa1-update.com` | phishing_lookalike | 0.5292 | **SUSPICIOUS** | 0 | brand_impersonation_in_domain |


---

## 11. Acceptance Gate

| Check | Required | Actual | Result |
|---|---|---|---|
| accuracy  | >= 0.99 | 0.9839  | FAIL |
| precision | >= 0.98 | 1.0000 | PASS |
| recall    | >= 0.98 | 0.9509    | FAIL |
| f1        | >= 0.98 | 0.9748        | FAIL |
| fpr       | <= 0.02 | 0.0000        | PASS |
| fnr       | <= 0.02 | 0.0491        | FAIL |


## FINAL VERDICT: **NOT READY**

One or more acceptance criteria failed. See table above for details.
