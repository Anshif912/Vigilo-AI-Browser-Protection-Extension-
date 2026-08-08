# VIGILO v4.3 Evidence Fusion Report

## 1. Untouched Holdout Split Evaluation (selected_threshold=0.80)

### Stage 1 (Raw ML Model)
- **Accuracy**: 0.9826
- **Precision**: 0.9997
- **Recall**: 0.9474
- **F1-Score**: 0.9729
- **FPR**: 0.0001
- **FNR**: 0.0526

### Stage 2 (Corroborated Model)
- **Generalization Accuracy**: 0.6970
- **Generalization Precision**: 0.9980
- **Generalization Recall**: 0.0774
- **Generalization F1**: 0.1436
- **False Positive Rate (FPR)**: 0.0001
- **False Negative Rate (FNR)**: 0.9226

---

## 2. Stage 2 Corroboration Effectiveness
- **Total holdout samples**: 20110
- **Stage-2 decisions changed**: 5746
- **Stage-2 decisions unchanged**: 14364
- **Stage-1 false positives corrected**: 1
- **Stage-1 false negatives corrected**: 0
- **New false positives introduced**: 0
- **New false negatives introduced**: 5745

---

## 3. Probability Calibration
| Probability Bucket | Sample Count | Actual Phishing Rate | Average Predicted Probability |
|---|---|---|---|
| 0.0-0.1 | 17934 | 0.0172 | 0.0340 |
| 0.1-0.2 | 535 | 0.0673 | 0.1331 |
| 0.2-0.3 | 71 | 0.2535 | 0.2347 |
| 0.3-0.4 | 65 | 0.4154 | 0.3483 |
| 0.4-0.5 | 43 | 0.8605 | 0.4708 |
| 0.5-0.6 | 52 | 0.8077 | 0.5372 |
| 0.6-0.7 | 88 | 0.9659 | 0.6604 |
| 0.7-0.8 | 254 | 0.9921 | 0.7595 |
| 0.8-0.9 | 581 | 0.9931 | 0.8447 |
| 0.9-1.0 | 17601 | 0.9999 | 0.9927 |


---

## 4. Final Verdict: **NOT READY**

---

## 5. Evidential Verification Matrix
### Category: HTTPS legitimate
| URL | Phishing Probability | Threat Decision State |
|---|---|---|
| `https://google.com` | 0.0507 | **SAFE** |
| `https://github.com` | 0.0507 | **SAFE** |
| `https://ollama.com` | 0.0507 | **SAFE** |

### Category: HTTP legitimate
| URL | Phishing Probability | Threat Decision State |
|---|---|---|
| `http://example.com` | 0.9994 | **SUSPICIOUS** |

### Category: HTTPS phishing
| URL | Phishing Probability | Threat Decision State |
|---|---|---|
| `https://g00gle-security-update.xyz` | 0.9840 | **HIGH_RISK** |

### Category: HTTP phishing
| URL | Phishing Probability | Threat Decision State |
|---|---|---|
| `http://sbi-kyc-update-portal.online` | 0.9992 | **CRITICAL** |

### Category: legitimate login
| URL | Phishing Probability | Threat Decision State |
|---|---|---|
| `https://github.com/login` | 0.0024 | **SAFE** |
| `https://paypal.com/login` | 0.0045 | **SAFE** |
| `https://microsoft.com/account` | 0.0005 | **SAFE** |

### Category: phishing login
| URL | Phishing Probability | Threat Decision State |
|---|---|---|
| `https://secure-document-share-login.xyz` | 0.7229 | **SAFE** |

### Category: brand impersonation
| URL | Phishing Probability | Threat Decision State |
|---|---|---|
| `https://google.com.example.org` | 0.9941 | **HIGH_RISK** |

### Category: homograph
| URL | Phishing Probability | Threat Decision State |
|---|---|---|
| `https://g00gle-security-update.xyz` | 0.9840 | **HIGH_RISK** |

### Category: typosquatting
| URL | Phishing Probability | Threat Decision State |
|---|---|---|
| `https://paypal-prepaid-update.com` | 0.6111 | **SUSPICIOUS** |


