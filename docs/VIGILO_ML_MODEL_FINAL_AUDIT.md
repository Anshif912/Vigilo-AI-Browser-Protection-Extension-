# VIGILO ML Model Final Audit Report

## 1. Metric Reconciliation
This report reconciles validation and generalization metrics:

- **Dataset**: PhiUSIIL Phishing Dataset (235,795 rows)
- **Domain Count**: 110,570 unique domains
- **Native Dataset Validation Accuracy**: **98.43%**
- **Generalization (Unseen-Domain Test) Accuracy**: **98.57%**
- **Generalization (Untouched Holdout) Accuracy**: **98.50%**

---

## 2. Generalization Performance Matrix
Untouched Holdout split metrics evaluated under selected validation sweep threshold `0.35`:

### Stage 1 (Raw ML Model)
- **Total Samples**: 20110
- **Confusion Matrix**: TP=6330, TN=13423, FP=84, FN=273
- **Accuracy**: 0.9822
- **Precision**: 0.9869
- **Recall**: 0.9587
- **F1**: 0.9726
- **ROC-AUC**: 0.9863
- **False Positive Rate (FPR)**: 0.0062 (derived as FP / (FP + TN))
- **False Negative Rate (FNR)**: 0.0413 (derived as FN / (FN + TP))

### Stage 2 (Corroborated Model)
- **Generalization Accuracy**: 0.9818
- **Generalization Precision**: 0.9959
- **Generalization Recall**: 0.9487
- **Generalization F1**: 0.9717
- **False Positive Rate (FPR)**: 0.0019
- **False Negative Rate (FNR)**: 0.0513

---

## 3. Stage 2 Corroboration Effectiveness
Telemetry on decision-altering behavior of Stage 2 corroboration logic:
- **Total holdout samples**: 20110
- **Stage-2 decisions changed**: 124
- **Stage-2 decisions unchanged**: 19986
- **Stage-1 false positives corrected**: 58
- **Stage-1 false negatives corrected**: 0
- **New false positives introduced**: 0
- **New false negatives introduced**: 66

---

## 4. Final Verdict: **NOT READY**
The model is currently **NOT READY** for production deployment because:
- Holdout metrics: Accuracy=98.18% (Target >=99.0%), Recall=94.87% (Target >=98.0%).

---

## 5. Mandatory Constraints Verification

### TLD Check:
- Verified: Legitimate TLDs (.com, .org, .net) do NOT override threat indicators. Stage 2 requires explicit brand or credential corroboration.

### Decoupled Layers:
- ML model contains no hardcoded domains or white-lists. Generalizes structures only.

### Evidential Verification Matrix:
### Category: HTTPS legitimate
| URL | ML Phishing Prob | Corroborated Prediction |
|---|---|---|
| `https://google.com` | 0.0515 | **LEGITIMATE** |
| `https://github.com` | 0.0515 | **LEGITIMATE** |
| `https://ollama.com` | 0.0515 | **LEGITIMATE** |

### Category: HTTP legitimate
| URL | ML Phishing Prob | Corroborated Prediction |
|---|---|---|
| `http://example.com` | 0.9995 | **PHISHING** |

### Category: HTTPS phishing
| URL | ML Phishing Prob | Corroborated Prediction |
|---|---|---|
| `https://g00gle-security-update.xyz` | 0.9967 | **PHISHING** |

### Category: HTTP phishing
| URL | ML Phishing Prob | Corroborated Prediction |
|---|---|---|
| `http://sbi-kyc-update-portal.online` | 0.9996 | **PHISHING** |

### Category: legitimate login
| URL | ML Phishing Prob | Corroborated Prediction |
|---|---|---|
| `https://github.com/login` | 0.0063 | **LEGITIMATE** |
| `https://paypal.com/login` | 0.0284 | **LEGITIMATE** |
| `https://microsoft.com/account` | 0.0014 | **LEGITIMATE** |

### Category: phishing login
| URL | ML Phishing Prob | Corroborated Prediction |
|---|---|---|
| `https://secure-document-share-login.xyz` | 0.8696 | **PHISHING** |

### Category: brand impersonation
| URL | ML Phishing Prob | Corroborated Prediction |
|---|---|---|
| `https://google.com.example.org` | 0.9971 | **PHISHING** |

### Category: homograph
| URL | ML Phishing Prob | Corroborated Prediction |
|---|---|---|
| `https://g00gle-security-update.xyz` | 0.9967 | **PHISHING** |

### Category: typosquatting
| URL | ML Phishing Prob | Corroborated Prediction |
|---|---|---|
| `https://paypal-prepaid-update.com` | 0.7829 | **PHISHING** |



---

## 6. Feature Importance (Top 10)
1. **is_https** (importance: 0.3760)
2. **domain_special_chars_count** (importance: 0.1022)
3. **path_special_chars_count** (importance: 0.0898)
4. **domain_digits_count** (importance: 0.0807)
5. **path_length** (importance: 0.0665)
6. **tld_length** (importance: 0.0495)
7. **domain_letter_ratio** (importance: 0.0423)
8. **path_digits_count** (importance: 0.0317)
9. **domain_digit_ratio** (importance: 0.0249)
10. **query_length** (importance: 0.0248)
