# VIGILO v4.3 Model Comparison & Ablation Report

| Configuration | Feature Count | Accuracy | Precision | Recall | F1-Score | False Positive Rate (FPR) | False Negative Rate (FNR) |
|---|---|---|---|---|---|---|---|
| Model A (All features) | 41 | 0.9847 | 0.9787 | 0.9990 | 0.9887 | 0.0445 | 0.0010 |
| Model B (No HTTPS) | 40 | 0.8258 | 0.8216 | 0.9460 | 0.8794 | 0.4203 | 0.0540 |
| Model C (Capped/Balanced HTTPS) | 41 | 0.8258 | 0.8216 | 0.9460 | 0.8794 | 0.4203 | 0.0540 |
| Model D (Structural + Semantic only) | 37 | 0.8245 | 0.8289 | 0.9309 | 0.8769 | 0.3932 | 0.0691 |
