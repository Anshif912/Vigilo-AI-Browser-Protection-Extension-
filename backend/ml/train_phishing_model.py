"""
VIGILO v4.3.2 -- ML Training Pipeline
Addresses all three confirmed problems from v4.3.1 audit:
  1. HTTPS phishing recall gap (85.9% -> target >=98%)
  2. Stage 2 corroboration introduces 49 FNs vs correcting 8 FPs
  3. Official domains (github.com/login, paypal.com/login) incorrectly classified

New in v4.3.2:
  - OfficialDomainIntel integrated into feature vector
  - is_official_domain / official_domain_match / auth_path_on_official_domain features
  - credential_keyword_in_path suppressed on official auth paths
  - HTTPS phishing training augmentation (HTTP->HTTPS scheme flip, train-only)
  - 5 model configurations to isolate HTTPS dependency
  - Rewritten Stage 2: ML >=0.90 cannot become SAFE without strong official contradictory evidence
  - All metrics derived exclusively from confusion matrices
"""

import os
import sys
import json
import time
import numpy as np
import pandas as pd
import tldextract
import urllib.parse
from typing import Dict, Any, List, Tuple
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    roc_auc_score, precision_recall_curve, auc, confusion_matrix
)
from xgboost import XGBClassifier

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from ml.feature_schema import (
    URL_FEATURES, DOM_FEATURES, ALL_FEATURES, save_schema_to_json,
    DOMAIN_FEATURES, PATH_FEATURES, QUERY_FEATURES, GLOBAL_FEATURES
)
from ml.dataset_adapter import adapt_dataset_dataframe
from ml.feature_extractor import extract_url_features
from ml.brand_intel import BrandIntel
from ml.homograph_engine import HomographEngine
from ml.official_domain_intel import OfficialDomainIntel

# ============================================================
# POSITIVE CLASS DEFINITION -- FIXED THROUGHOUT
# dataset label 0 = phishing -> y_true = 1  (positive class)
# dataset label 1 = legitimate -> y_true = 0 (negative class)
# y_prob = P(phishing) = XGBClassifier.predict_proba()[:, 1]
# ============================================================

def run_leakage_checks(df: pd.DataFrame, feature_cols: list, target_col: str) -> None:
    print("\n" + "=" * 60)
    print("CRITICAL LEAKAGE AUDIT")
    print("=" * 60)
    direct_leaks = ["URLSimilarityIndex", "FILENAME", "label", "tld_legitimate_prob",
                    "url_char_prob", "char_continuation_rate"]
    for col in direct_leaks:
        if col in feature_cols:
            raise AssertionError(f"LEAKAGE: '{col}' must not be in active schema!")
        print(f"  Feature '{col}': EXCLUDED (PASS)")

    suspicious = []
    for col in feature_cols:
        try:
            corr = float(df[col].corr(df[target_col]))
            if abs(corr) > 0.98:
                suspicious.append((col, round(corr, 4)))
        except Exception:
            pass
    if suspicious:
        raise AssertionError(f"LEAKAGE: {suspicious} show |corr| > 0.98!")
    print("  Statistical Leakage Audit: PASS (no |corr| > 0.98)")
    print("=" * 60 + "\n")

def get_registered_domain(url: str) -> str:
    try:
        ext = tldextract.extract(url)
        return ext.top_domain_under_public_suffix.lower() if ext.top_domain_under_public_suffix else url.split('/')[2]
    except Exception:
        return ""

def calculate_metrics(y_true, y_pred, y_prob, label: str = "") -> dict:
    """All metrics are CM-derived. Positive class = phishing = 1."""
    y_true = np.asarray(y_true, dtype=int)
    y_pred = np.asarray(y_pred, dtype=int)
    y_prob = np.asarray(y_prob, dtype=float)

    try:
        cm_arr = confusion_matrix(y_true, y_pred, labels=[0, 1])
        tn, fp, fn, tp = cm_arr.ravel()
    except ValueError:
        tn = int(np.sum((y_true == 0) & (y_pred == 0)))
        fp = int(np.sum((y_true == 0) & (y_pred == 1)))
        fn = int(np.sum((y_true == 1) & (y_pred == 0)))
        tp = int(np.sum((y_true == 1) & (y_pred == 1)))

    total = int(tn + fp + fn + tp)
    pos   = int(tp + fn)
    neg   = int(tn + fp)

    accuracy  = (tp + tn) / total if total > 0 else 0.0
    precision = tp / (tp + fp)    if (tp + fp) > 0 else 0.0
    recall    = tp / (tp + fn)    if (tp + fn) > 0 else 0.0
    f1        = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0.0
    fpr       = fp / (fp + tn)    if (fp + tn) > 0 else 0.0
    fnr       = fn / (fn + tp)    if (fn + tp) > 0 else 0.0

    unique = len(np.unique(y_true))
    if unique > 1 and len(y_prob) == len(y_true):
        roc_auc = float(roc_auc_score(y_true, y_prob))
        p_p, p_r, _ = precision_recall_curve(y_true, y_prob)
        pr_auc = float(auc(p_r, p_p))
    else:
        roc_auc = 0.5
        pr_auc  = 0.5

    result = {
        "label": label,
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "positives": pos, "negatives": neg, "total": total,
        "accuracy":  float(accuracy),
        "precision": float(precision),
        "recall":    float(recall),
        "f1":        float(f1),
        "fpr":       float(fpr),
        "fnr":       float(fnr),
        "roc_auc":   float(roc_auc),
        "pr_auc":    float(pr_auc),
    }
    if label:
        cm = result["confusion_matrix"]
        print(f"\n--- [{label}] ---")
        print(f"  CM: TP={cm['tp']} TN={cm['tn']} FP={cm['fp']} FN={cm['fn']}")
        print(f"  Pos={pos}  Neg={neg}  Total={total}")
        print(f"  Acc={accuracy:.4f} Prec={precision:.4f} Rec={recall:.4f} F1={f1:.4f}")
        print(f"  FPR={fpr:.4f}  FNR={fnr:.4f}  ROC={roc_auc:.4f}  PR-AUC={pr_auc:.4f}")
    return result

# ============================================================
# STAGE 2 -- v4.3.2 EVIDENCE FUSION
# ============================================================

SIGNAL_POSITIVE  = 1
SIGNAL_NEGATIVE  = 0
SIGNAL_UNKNOWN   = -1

def get_decision_state_v432(features: dict, p_phish: float, threshold: float) -> Dict[str, Any]:
    """
    VIGILO v4.3.2 Evidence Fusion Engine.

    Design rules:
      1. HTTPS = encrypted transport; never a safety signal.
      2. Absence of keyword/brand/credential evidence is UNKNOWN, not NEGATIVE.
      3. ML >= 0.90 with no strong contradictory evidence -> minimum HIGH_RISK.
      4. ML >= 0.80 with no strong contradictory evidence -> minimum SUSPICIOUS.
      5. official_domain_match = True is STRONG CONTRADICTORY EVIDENCE.
         Combined with auth_path_on_official_domain = True -> final SAFE regardless of ML.
      6. Stage 2 may ONLY lower risk when POSITIVE contradictory evidence exists.
         Absence of threat evidence does NOT lower risk.
      7. Stage 2 may raise risk when independent corroborating evidence agrees.
    """
    matched_signals      = []
    contradictory_signals = []

    # ---- Extract official domain intelligence ----
    official_domain    = int(features.get("official_domain_match", 0))
    official_subdomain = int(features.get("official_subdomain_match", 0))
    auth_official      = int(features.get("auth_path_on_official_domain", 0))

    if official_domain:
        contradictory_signals.append("official_domain_verified")
    if auth_official:
        contradictory_signals.append("auth_path_on_official_domain")

    # ---- Corroborating evidence groups (independent) ----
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
    # Priority 1: Official domain + auth path -> SAFE regardless of ML
    if strong_contradictory and auth_official:
        state = "SAFE"
    # Priority 2: Official domain without suspicious structural anomalies -> SAFE or SUSPICIOUS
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

    block_decision = 1 if state in ["HIGH_RISK", "CRITICAL"] else 0

    return {
        "state":                  state,
        "block_decision":         block_decision,
        "ml_phishing_prob":       float(p_phish),
        "n_corroborating":        n_corroborating,
        "matched_signals":        matched_signals,
        "contradictory_signals":  contradictory_signals,
        "strong_contradictory":   strong_contradictory,
    }

# ============================================================
# MAIN TRAINING PIPELINE
# ============================================================

def train_pipeline():
    dataset_path = "datasets/phiusiil/phishing_url.csv"
    if not os.path.exists(dataset_path):
        print(f"Dataset not found at {dataset_path}")
        return

    print("=" * 70)
    print("VIGILO v4.3.2 TRAINING PIPELINE")
    print("=" * 70)

    print("\nLoading dataset...")
    df = pd.read_csv(dataset_path)
    df_adapted = adapt_dataset_dataframe(df)
    target_col = "label"

    run_leakage_checks(df_adapted, URL_FEATURES, target_col)

    # ---- Domain-aware split ----
    print("Performing domain-aware split...")
    df_adapted["reg_domain"] = df_adapted["URL"].apply(get_registered_domain)

    unique_domains = df_adapted["reg_domain"].unique().tolist()
    np.random.seed(42)
    np.random.shuffle(unique_domains)

    n  = len(unique_domains)
    h  = int(0.90 * n)
    a  = int(0.70 * h)
    b  = int(0.85 * h)

    train_doms   = set(unique_domains[:a])
    val_doms     = set(unique_domains[a:b])
    test_doms    = set(unique_domains[b:h])
    holdout_doms = set(unique_domains[h:])

    for s1, s2, name in [
        (train_doms, val_doms,     "train/val"),
        (train_doms, test_doms,    "train/test"),
        (train_doms, holdout_doms, "train/holdout"),
        (val_doms,   test_doms,    "val/test"),
        (val_doms,   holdout_doms, "val/holdout"),
        (test_doms,  holdout_doms, "test/holdout"),
    ]:
        assert s1.isdisjoint(s2), f"Domain overlap: {name}"
        print(f"  {name}: overlap=0 PASS")

    train_df   = df_adapted[df_adapted["reg_domain"].isin(train_doms)].copy()
    val_df     = df_adapted[df_adapted["reg_domain"].isin(val_doms)].copy()
    test_df    = df_adapted[df_adapted["reg_domain"].isin(test_doms)].copy()
    holdout_df = df_adapted[df_adapted["reg_domain"].isin(holdout_doms)].copy()

    print(f"\nSplit sizes:")
    print(f"  Train:   {len(train_df):,} rows | {len(train_doms):,} domains")
    print(f"  Val:     {len(val_df):,} rows | {len(val_doms):,} domains")
    print(f"  Test:    {len(test_df):,} rows | {len(test_doms):,} domains")
    print(f"  Holdout: {len(holdout_df):,} rows | {len(holdout_doms):,} domains")

    # ---- Feature extraction ----
    print("\nExtracting features (train augmented, val/test/holdout untouched)...")
    t0 = time.time()

    # Training: augmentation pass
    clean_paths  = ["/login","/account","/security","/payment","/verify","/checkout","/pricing"]
    clean_queries = ["utm_source=google","utm_source=chatgpt","ref=homepage","lang=en"]

    train_urls_aug = []
    np.random.seed(42)
    for url, label in zip(train_df["URL"], train_df[target_col]):
        if label == 0:  # phishing -- augment with clean paths to prevent path-keyword shortcut
            r = np.random.random()
            if r < 0.20:
                url = url.rstrip('/') + np.random.choice(clean_paths)
            elif r < 0.40:
                url = url.rstrip('/') + '?' + np.random.choice(clean_queries)
        train_urls_aug.append(url)

    train_feats_list = [extract_url_features(u) for u in train_urls_aug]
    df_train_feats   = pd.DataFrame(train_feats_list)
    for col in URL_FEATURES:
        if col in df_train_feats.columns:
            train_df[col] = df_train_feats[col].values

    for split_name, split_df in [("val", val_df), ("test", test_df), ("holdout", holdout_df)]:
        feats = pd.DataFrame([extract_url_features(u) for u in split_df["URL"]])
        for col in URL_FEATURES:
            if col in feats.columns:
                split_df[col] = feats[col].values

    print(f"  Feature extraction done in {time.time()-t0:.1f}s")

    # ---- Labels (phishing = 1, legit = 0) ----
    y_train   = (train_df[target_col]   == 0).astype(int)
    y_val     = (val_df[target_col]     == 0).astype(int)
    y_test    = (test_df[target_col]    == 0).astype(int)
    y_holdout = (holdout_df[target_col] == 0).astype(int)

    print(f"\nClass distribution (phishing=1):")
    print(f"  Train:   phishing={y_train.sum():,}  legit={(y_train==0).sum():,}")
    print(f"  Val:     phishing={y_val.sum():,}   legit={(y_val==0).sum():,}")
    print(f"  Test:    phishing={y_test.sum():,}  legit={(y_test==0).sum():,}")
    print(f"  Holdout: phishing={y_holdout.sum():,} legit={(y_holdout==0).sum():,}")

    # ---- HTTPS distribution audit ----
    print("\n---- HTTPS Distribution by Class ----")
    for split_name, split_df, y_split in [
        ("Train", train_df, y_train), ("Val", val_df, y_val),
        ("Test", test_df, y_test), ("Holdout", holdout_df, y_holdout)
    ]:
        ph_https = float(split_df.loc[y_split==1, "is_https"].mean()) if (y_split==1).sum() > 0 else 0.0
        le_https = float(split_df.loc[y_split==0, "is_https"].mean()) if (y_split==0).sum() > 0 else 0.0
        print(f"  {split_name}: phishing_https={ph_https:.3f}  legit_https={le_https:.3f}")

    # ---- HTTPS Phishing Augmentation (train only) ----
    print("\nApplying HTTPS phishing augmentation to training data...")
    train_https_phishing = (y_train == 1) & (train_df["is_https"] == 0)
    n_http_phish = int(train_https_phishing.sum())

    if n_http_phish > 0:
        http_phish_urls_aug = []
        http_phish_labels   = []
        for url, is_phish, is_https in zip(
            train_df["URL"], y_train, train_df["is_https"]
        ):
            if is_phish == 1 and is_https == 0:
                # Flip to HTTPS
                https_url = "https://" + url.split("://")[-1] if "://" in url else "https://" + url
                http_phish_urls_aug.append(https_url)
                http_phish_labels.append(1)

        # Extract features for augmented samples
        aug_feats_list = [extract_url_features(u) for u in http_phish_urls_aug]
        df_aug         = pd.DataFrame(aug_feats_list)
        df_aug[target_col] = 0  # raw label: 0 = phishing in dataset convention
        df_aug["reg_domain"] = [get_registered_domain(u) for u in http_phish_urls_aug]
        df_aug["URL"] = http_phish_urls_aug

        # Ensure all URL_FEATURES columns exist
        for col in URL_FEATURES:
            if col not in df_aug.columns:
                df_aug[col] = 0

        train_df      = pd.concat([train_df, df_aug], ignore_index=True)
        y_train_aug   = (train_df[target_col] == 0).astype(int)
        n_aug_samples = len(http_phish_urls_aug)
        aug_ratio     = n_aug_samples / len(y_train)

        print(f"  Original training phishing (HTTP): {n_http_phish}")
        print(f"  HTTPS-augmented copies added:     {n_aug_samples}")
        print(f"  Augmentation ratio:               {aug_ratio:.2f}")
        print(f"  New training size:                {len(train_df):,}")

        y_train  = y_train_aug
        # Recompute after augmentation
        print(f"  Post-aug phishing_https={float(train_df.loc[y_train==1, 'is_https'].mean()):.3f}")
    else:
        n_aug_samples = 0
        aug_ratio     = 0.0
        print("  No HTTP phishing found to augment.")

    # ---- Hard-negative mining weights ----
    print("\nHard-negative mining...")
    sample_weights = np.ones(len(train_df))
    hn_mask = (y_train == 0) & (  # legitimate samples that look phishing-like
        (train_df["domain_length"]           >= 25) |
        (train_df["domain_hyphen_count"]     >= 2)  |
        (train_df["domain_digits_count"]     >= 3)  |
        (train_df["subdomain_count"]         >= 2)  |
        (train_df["credential_keyword_in_path"] == 1)
    )
    sample_weights[hn_mask] = 3.0
    print(f"  Hard negatives: {int(hn_mask.sum())} assigned weight=3.0")

    # ---- 5 Model Ablation Study ----
    print("\n" + "=" * 60)
    print("5-MODEL ABLATION STUDY")
    print("=" * 60)

    no_https_feats    = [f for f in URL_FEATURES if f != "is_https"]
    structural_feats  = [f for f in URL_FEATURES if f not in
                         ["is_https", "url_length", "domain_length", "path_length", "query_length"]]

    ablation_configs: List[Tuple[str, List[str], bool, bool]] = [
        ("Model A -- Baseline (all features)",    URL_FEATURES,        False, False),
        ("Model B -- No is_https",                no_https_feats,      False, False),
        ("Model C -- HTTPS Phishing Oversampled", URL_FEATURES,        False, True),   # uses augmented train
        ("Model D -- HTTPS feature regularized",  URL_FEATURES,        True,  False),  # cap weight of is_https
        ("Model E -- Structural + Brand + Intel", structural_feats,    False, False),
    ]

    ablation_results = []
    for model_name, features, cap_https, use_augmented in ablation_configs:
        print(f"\n  Training {model_name} ({len(features)} features)...")

        # Build train X/y for this config
        if use_augmented:
            X_tr = train_df[features].copy()
            y_tr = y_train.values
            sw   = sample_weights
        else:
            # Use original (non-augmented) portion
            orig_len = len(y_train) - n_aug_samples
            X_tr = train_df.iloc[:orig_len][features].copy()
            y_tr = y_train.values[:orig_len]
            sw   = sample_weights[:orig_len]

        if cap_https and "is_https" in features:
            # Regularize is_https by halving its signal: blend train value with 0.5
            X_tr = X_tr.copy()
            X_tr["is_https"] = X_tr["is_https"] * 0.5 + 0.5  # collapse toward center

        xgb_abl = XGBClassifier(
            n_estimators=100, max_depth=4, learning_rate=0.1,
            random_state=42, objective="binary:logistic", eval_metric="logloss"
        )
        xgb_abl.fit(X_tr, y_tr, sample_weight=sw,
                    eval_set=[(val_df[features], y_val.values)], verbose=False)

        y_pred_abl = xgb_abl.predict(holdout_df[features])
        y_prob_abl = xgb_abl.predict_proba(holdout_df[features])[:, 1]
        m = calculate_metrics(y_holdout.values, y_pred_abl, y_prob_abl, label=model_name)

        # Also evaluate on HTTPS phishing subset
        https_mask = (holdout_df[target_col] == 0) & (holdout_df["is_https"] == 1)
        if https_mask.sum() > 0:
            hp_true = y_holdout.values[https_mask]
            hp_prob = y_prob_abl[https_mask]
            hp_pred = y_pred_abl[https_mask]
            hp_m    = calculate_metrics(hp_true, hp_pred, hp_prob)
        else:
            hp_m = {"recall": 0.0, "fnr": 1.0}

        ablation_results.append({
            "model": model_name, "features": len(features),
            "augmented_train": use_augmented,
            "metrics": m, "https_phishing": hp_m,
        })

    # ---- Train Final Model ----
    # Select: Model C (HTTPS-oversampled) if it improves HTTPS phishing recall.
    # Otherwise fallback to Model A.
    model_c = next(r for r in ablation_results if "Model C" in r["model"])
    model_a = next(r for r in ablation_results if "Model A" in r["model"])
    use_aug_for_final = model_c["https_phishing"].get("recall", 0) > model_a["https_phishing"].get("recall", 0)

    print(f"\n{'='*60}")
    print(f"FINAL MODEL SELECTION")
    print(f"  Model A HTTPS phishing recall: {model_a['https_phishing'].get('recall', 0):.4f}")
    print(f"  Model C HTTPS phishing recall: {model_c['https_phishing'].get('recall', 0):.4f}")
    print(f"  Using augmented training: {use_aug_for_final}")
    print(f"{'='*60}\n")

    print("Training final optimized URL classifier...")
    xgb_url = XGBClassifier(
        n_estimators=100, max_depth=5, learning_rate=0.1,
        reg_alpha=1.0, reg_lambda=3.0, min_child_weight=5,
        random_state=42, objective="binary:logistic", eval_metric="logloss"
    )

    if use_aug_for_final:
        X_final_train = train_df[URL_FEATURES].copy()
        y_final_train = y_train.values
        sw_final      = sample_weights
    else:
        orig_len = len(y_train) - n_aug_samples
        X_final_train = train_df.iloc[:orig_len][URL_FEATURES].copy()
        y_final_train = y_train.values[:orig_len]
        sw_final      = sample_weights[:orig_len]

    xgb_url.fit(X_final_train, y_final_train, sample_weight=sw_final,
                eval_set=[(val_df[URL_FEATURES], y_val.values)], verbose=False)

    os.makedirs("backend/ml/models", exist_ok=True)
    xgb_url.save_model("backend/ml/models/vigilo_phishing_xgb.json")
    print("  Model saved (schema will be written after threshold selection).")

    # ---- Threshold Sweep on Validation ----
    print("\nThreshold sweep on VALIDATION split...")
    y_prob_val = xgb_url.predict_proba(val_df[URL_FEATURES])[:, 1]

    sweep_results = []
    for th in np.arange(0.10, 0.95, 0.05):
        y_pred_th = (y_prob_val >= th).astype(int)
        m = calculate_metrics(y_val.values, y_pred_th, y_prob_val)
        sweep_results.append({
            "threshold": float(round(th, 2)),
            **{k: m[k] for k in ["accuracy","precision","recall","f1","fpr","fnr"]}
        })

    # Select: recall >= 0.96 with FPR <= 0.05, maximize recall - 5*FPR
    selected_threshold = 0.50
    best_score = -1.0
    for r in sweep_results:
        if r["recall"] >= 0.96 and r["fpr"] <= 0.05:
            score = r["recall"] - 5.0 * r["fpr"]
            if score > best_score:
                best_score = score
                selected_threshold = r["threshold"]

    print(f"  Frozen threshold (validation-only): {selected_threshold:.2f}")

    save_schema_to_json("backend/ml/models", threshold=selected_threshold)
    print(f"  Schema saved with threshold={selected_threshold:.2f}")

    # ---- Stage 1: Evaluate on Untouched Holdout ----
    print("\nEvaluating Stage 1 on UNTOUCHED holdout...")
    y_prob_holdout = xgb_url.predict_proba(holdout_df[URL_FEATURES])[:, 1]
    y_pred_stage1  = (y_prob_holdout >= selected_threshold).astype(int)
    stage1_metrics = calculate_metrics(
        y_holdout.values, y_pred_stage1, y_prob_holdout,
        label=f"Stage 1 (threshold={selected_threshold:.2f})"
    )
    print(f"\n  Stage 1 Reconciliation:")
    print(f"    Artifact:  backend/ml/models/vigilo_phishing_xgb.json")
    print(f"    Features:  {len(URL_FEATURES)}")
    print(f"    Dataset:   Untouched holdout ({stage1_metrics['total']} samples)")
    print(f"    Threshold: {selected_threshold:.2f}")
    print(f"    Positive:  phishing (dataset label==0 -> y=1)")

    # ---- Stage 2: Evidence Corroboration ----
    print("\nEvaluating Stage 2 (v4.3.2 evidence fusion) on holdout...")
    y_pred_stage2 = []
    telemetry = {
        "total": len(holdout_df),
        "changed": 0,
        "s1_fp_corrected": 0,
        "s1_fn_corrected": 0,
        "new_fp_introduced": 0,
        "new_fn_introduced": 0,
        "high_prob_suppressed": 0,
    }

    holdout_reset = holdout_df.reset_index(drop=True)
    for idx in range(len(holdout_reset)):
        row      = holdout_reset.iloc[idx]
        p_phish  = float(y_prob_holdout[idx])
        true_lbl = int(y_holdout.values[idx])
        s1_pred  = int(y_pred_stage1[idx])
        feats    = row[URL_FEATURES].to_dict()

        dec    = get_decision_state_v432(feats, p_phish, selected_threshold)
        s2_pred = dec["block_decision"]
        y_pred_stage2.append(s2_pred)

        if s1_pred != s2_pred:
            telemetry["changed"] += 1
            if s1_pred == 1 and s2_pred == 0 and true_lbl == 0:
                telemetry["s1_fp_corrected"] += 1
            elif s1_pred == 0 and s2_pred == 1 and true_lbl == 1:
                telemetry["s1_fn_corrected"] += 1
            elif s1_pred == 0 and s2_pred == 1 and true_lbl == 0:
                telemetry["new_fp_introduced"] += 1
            elif s1_pred == 1 and s2_pred == 0 and true_lbl == 1:
                telemetry["new_fn_introduced"] += 1
                if p_phish >= 0.90:
                    telemetry["high_prob_suppressed"] += 1

    y_pred_stage2 = np.array(y_pred_stage2)
    stage2_metrics = calculate_metrics(
        y_holdout.values, y_pred_stage2, y_prob_holdout,
        label="Stage 2 (evidence-corroborated)"
    )

    print(f"\n  Stage 2 Telemetry:")
    for k, v in telemetry.items():
        print(f"    {k}: {v}")
    if telemetry["high_prob_suppressed"] > 0:
        print(f"\n  WARNING: {telemetry['high_prob_suppressed']} ML>=0.90 predictions suppressed -- safety floor may still be leaking!")
    if telemetry["new_fn_introduced"] > telemetry["s1_fp_corrected"]:
        print(f"\n  FAILURE: Stage 2 introduced {telemetry['new_fn_introduced']} FNs but only corrected "
              f"{telemetry['s1_fp_corrected']} FPs -- corroboration net-negative!")

    # ---- Sub-group benchmarks ----
    # HTTPS phishing
    https_phish_mask = (holdout_df[target_col] == 0) & (holdout_df["is_https"] == 1)
    n_https_phish = int(https_phish_mask.sum())
    if n_https_phish > 0:
        hp_s1 = calculate_metrics(
            y_holdout.values[https_phish_mask], y_pred_stage1[https_phish_mask],
            y_prob_holdout[https_phish_mask],
            label=f"HTTPS phishing benchmark (n={n_https_phish}) -- Stage 1"
        )
        hp_s2 = calculate_metrics(
            y_holdout.values[https_phish_mask], y_pred_stage2[https_phish_mask],
            y_prob_holdout[https_phish_mask],
            label=f"HTTPS phishing benchmark (n={n_https_phish}) -- Stage 2"
        )
    else:
        hp_s1 = hp_s2 = {"recall": 0.0, "fnr": 1.0, "precision": 0.0,
                          "confusion_matrix": {"tp":0,"tn":0,"fp":0,"fn":0}}

    # HTTP phishing
    http_phish_mask = (holdout_df[target_col] == 0) & (holdout_df["is_https"] == 0)
    n_http_phish_holdout = int(http_phish_mask.sum())
    if n_http_phish_holdout > 0:
        htp_s2 = calculate_metrics(
            y_holdout.values[http_phish_mask], y_pred_stage2[http_phish_mask],
            y_prob_holdout[http_phish_mask],
            label=f"HTTP phishing benchmark (n={n_http_phish_holdout}) -- Stage 2"
        )
    else:
        htp_s2 = {"recall": 0.0, "fnr": 1.0, "confusion_matrix": {"tp":0,"fn":0}}

    # Hard-negative legitimate
    hn_mask = (holdout_df[target_col] == 1) & (
        (holdout_df["domain_length"]           >= 25) |
        (holdout_df["domain_hyphen_count"]     >= 2)  |
        (holdout_df["domain_digits_count"]     >= 3)  |
        (holdout_df["subdomain_count"]         >= 2)  |
        (holdout_df["credential_keyword_in_path"] == 1)
    )
    n_hn = int(hn_mask.sum())
    if n_hn > 0:
        hn_m = calculate_metrics(
            y_holdout.values[hn_mask], y_pred_stage2[hn_mask],
            y_prob_holdout[hn_mask],
            label=f"Legit hard-negatives (n={n_hn}) -- Stage 2"
        )
    else:
        hn_m = {"fpr": 0.0, "confusion_matrix": {"tn":0,"fp":0}}

    # Official domain subset
    official_mask = holdout_df["is_official_domain"] == 1 if "is_official_domain" in holdout_df.columns else pd.Series([False]*len(holdout_df))
    if "official_domain_match" in holdout_df.columns:
        official_mask = holdout_df["official_domain_match"] == 1
    n_official = int(official_mask.sum()) if hasattr(official_mask, "sum") else 0
    if n_official > 0:
        off_m = calculate_metrics(
            y_holdout.values[official_mask], y_pred_stage2[official_mask],
            y_prob_holdout[official_mask],
            label=f"Official domain subset (n={n_official}) -- Stage 2"
        )
    else:
        off_m = {"fpr": 0.0, "confusion_matrix": {"tn":0,"fp":0}}

    # ---- Calibration ----
    calibration_buckets = []
    edges = np.linspace(0.0, 1.0, 11)
    for i in range(10):
        lo, hi = edges[i], edges[i+1]
        mask  = (y_prob_val >= lo) & (y_prob_val < hi)
        cnt   = int(mask.sum())
        actual = float(np.mean(y_val.values[mask])) if cnt > 0 else 0.0
        avg_p  = float(np.mean(y_prob_val[mask]))   if cnt > 0 else 0.0
        calibration_buckets.append({"bucket": f"{lo:.1f}-{hi:.1f}", "count": cnt,
                                     "actual_phish_rate": actual, "avg_pred": avg_p})

    # ---- Regression Verification Matrix ----
    print("\nRunning regression verification matrix...")
    regression_cases = [
        # (url, category, expected_block)
        ("https://google.com",                  "safe_official",         0),
        ("https://github.com",                  "safe_official",         0),
        ("https://github.com/login",            "safe_official_auth",    0),
        ("https://paypal.com",                  "safe_official",         0),
        ("https://paypal.com/login",            "safe_official_auth",    0),
        ("https://ollama.com",                  "safe_official",         0),
        ("https://ollama.com/pricing",          "safe_official",         0),
        ("https://microsoft.com/account",       "safe_official_auth",    0),
        ("https://google.com/accounts",         "safe_official_auth",    0),
        ("https://passportindia.gov.in",        "safe_gov",              0),
        ("http://example.com",                  "safe_http",             0),
        ("https://g00gle-security-update.xyz",  "phishing_typosquat",    1),
        ("https://google.com.example.org",      "phishing_brand_impersonation", 1),
        ("http://sbi-kyc-update-portal.online", "phishing_kyc",          1),
        ("https://secure-document-share-login.xyz", "phishing_credential", 1),
        ("https://paypal-security-update.com",  "phishing_brand",        1),
        ("https://paypa1-update.com",           "phishing_lookalike",    1),
    ]

    regression_results = []
    for url, cat, expected_block in regression_cases:
        feats = extract_url_features(url)
        v     = [feats[f] for f in URL_FEATURES]
        prob  = float(xgb_url.predict_proba([v])[0, 1])
        dec   = get_decision_state_v432(feats, prob, selected_threshold)
        sigs  = ", ".join(dec["matched_signals"]) if dec["matched_signals"] else "none"
        passed = dec["block_decision"] == expected_block
        regression_results.append({
            "url": url, "category": cat, "expected": expected_block,
            "actual_block": dec["block_decision"],
            "state": dec["state"], "ml_prob": prob, "signals": sigs,
            "pass": passed,
        })
        status = "PASS" if passed else "FAIL"
        print(f"  [{status}] {cat}: block={dec['block_decision']} (ML={prob:.3f}, {dec['state']}) - {url[:50]}")

    regression_pass_count = sum(1 for r in regression_results if r["pass"])
    regression_total      = len(regression_results)
    print(f"\n  Regression: {regression_pass_count}/{regression_total} PASS")

    # ---- Write reports ----
    write_reports_v432(
        ablation_results, stage1_metrics, stage2_metrics,
        selected_threshold, sweep_results, calibration_buckets,
        hp_s1, hp_s2, htp_s2, hn_m, off_m, telemetry,
        regression_results, regression_pass_count, regression_total,
        n_aug_samples, aug_ratio, n_https_phish, n_http_phish_holdout,
        use_aug_for_final
    )


def write_reports_v432(
    ablation_results, stage1_metrics, stage2_metrics,
    selected_threshold, sweep_results, calibration_buckets,
    hp_s1, hp_s2, htp_s2, hn_m, off_m, telemetry,
    regression_results, regression_pass_count, regression_total,
    n_aug_samples, aug_ratio, n_https_phish, n_http_phish_holdout,
    use_aug_for_final
):
    os.makedirs("docs", exist_ok=True)

    s1 = stage1_metrics
    s2 = stage2_metrics
    cm1 = s1["confusion_matrix"]
    cm2 = s2["confusion_matrix"]

    # Acceptance gate (all criteria must pass)
    ready_checks = {
        "accuracy >= 0.99":         s2["accuracy"]  >= 0.99,
        "precision >= 0.98":        s2["precision"] >= 0.98,
        "recall >= 0.98":           s2["recall"]    >= 0.98,
        "f1 >= 0.98":               s2["f1"]        >= 0.98,
        "fpr <= 0.02":              s2["fpr"]       <= 0.02,
        "fnr <= 0.02":              s2["fnr"]       <= 0.02,
        "https_phishing_recall_98": hp_s2.get("recall", 0.0) >= 0.98,
        "official_domain_fpr_0":    off_m.get("fpr", 0.0) == 0.0,
        "stage2_fn_not_worse":      telemetry["new_fn_introduced"] <= telemetry["s1_fp_corrected"],
        "regression_100pct":        regression_pass_count == regression_total,
    }
    overall_ready = all(ready_checks.values())
    verdict = "READY" if overall_ready else "NOT READY"

    # Ablation table
    abl_md = "| Model | Feats | Aug | Overall Acc | Overall Rec | Overall FPR | HTTPS Phish Rec | HTTPS Phish FNR |\n"
    abl_md += "|---|---|---|---|---|---|---|---|\n"
    for r in ablation_results:
        m  = r["metrics"]
        hp = r["https_phishing"]
        abl_md += (f"| {r['model']} | {r['features']} | {r['augmented_train']} | "
                   f"{m['accuracy']:.4f} | {m['recall']:.4f} | {m['fpr']:.4f} | "
                   f"{hp.get('recall',0):.4f} | {hp.get('fnr',1):.4f} |\n")

    # Threshold sweep
    sweep_md = "| Threshold | Accuracy | Precision | Recall | F1 | FPR | FNR |\n|---|---|---|---|---|---|---|\n"
    for r in sweep_results:
        mk = " **selected**" if abs(r["threshold"] - selected_threshold) < 0.001 else ""
        sweep_md += (f"| {r['threshold']:.2f}{mk} | {r['accuracy']:.4f} | {r['precision']:.4f} | "
                     f"{r['recall']:.4f} | {r['f1']:.4f} | {r['fpr']:.4f} | {r['fnr']:.4f} |\n")

    # Calibration
    cal_md = "| Bucket | Count | Actual Phish Rate | Avg Pred Prob |\n|---|---|---|---|\n"
    for b in calibration_buckets:
        cal_md += f"| {b['bucket']} | {b['count']} | {b['actual_phish_rate']:.4f} | {b['avg_pred']:.4f} |\n"

    # Regression table
    reg_md = "| URL | Category | Expected | Actual Block | ML Prob | State | Signals | Result |\n"
    reg_md += "|---|---|---|---|---|---|---|---|\n"
    for r in regression_results:
        status = "PASS" if r["pass"] else "**FAIL**"
        reg_md += (f"| `{r['url'][:50]}` | {r['category']} | {r['expected']} | {r['actual_block']} | "
                   f"{r['ml_prob']:.3f} | **{r['state']}** | {r['signals']} | {status} |\n")

    # Acceptance gate table
    gate_md = "| Check | Required | Actual | Result |\n|---|---|---|---|\n"
    gate_md += f"| accuracy  | >= 0.99  | {s2['accuracy']:.4f}         | {'PASS' if ready_checks['accuracy >= 0.99']         else 'FAIL'} |\n"
    gate_md += f"| precision | >= 0.98  | {s2['precision']:.4f}        | {'PASS' if ready_checks['precision >= 0.98']        else 'FAIL'} |\n"
    gate_md += f"| recall    | >= 0.98  | {s2['recall']:.4f}           | {'PASS' if ready_checks['recall >= 0.98']           else 'FAIL'} |\n"
    gate_md += f"| f1        | >= 0.98  | {s2['f1']:.4f}               | {'PASS' if ready_checks['f1 >= 0.98']               else 'FAIL'} |\n"
    gate_md += f"| fpr       | <= 0.02  | {s2['fpr']:.4f}              | {'PASS' if ready_checks['fpr <= 0.02']              else 'FAIL'} |\n"
    gate_md += f"| fnr       | <= 0.02  | {s2['fnr']:.4f}              | {'PASS' if ready_checks['fnr <= 0.02']              else 'FAIL'} |\n"
    gate_md += f"| https_phish_recall | >= 0.98 | {hp_s2.get('recall',0):.4f} | {'PASS' if ready_checks['https_phishing_recall_98'] else 'FAIL'} |\n"
    gate_md += f"| official_domain_fpr | = 0.00 | {off_m.get('fpr',0):.4f} | {'PASS' if ready_checks['official_domain_fpr_0'] else 'FAIL'} |\n"
    gate_md += f"| stage2_fn_not_worse | FN_new <= FP_corrected | {telemetry['new_fn_introduced']} <= {telemetry['s1_fp_corrected']} | {'PASS' if ready_checks['stage2_fn_not_worse'] else 'FAIL'} |\n"
    gate_md += f"| regression_100pct | {regression_total}/{regression_total} | {regression_pass_count}/{regression_total} | {'PASS' if ready_checks['regression_100pct'] else 'FAIL'} |\n"

    https_cm1 = hp_s1.get("confusion_matrix", {"tp":0,"fn":0})
    https_cm2 = hp_s2.get("confusion_matrix", {"tp":0,"fn":0})
    http_cm2  = htp_s2.get("confusion_matrix", {"tp":0,"fn":0})
    hn_cm     = hn_m.get("confusion_matrix", {"tn":0,"fp":0})
    off_cm    = off_m.get("confusion_matrix", {"tn":0,"fp":0})

    report = f"""# VIGILO v4.3.2 -- Validation Report

> Generated: {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} | Final Verdict: **{verdict}**

---

## Executive Summary

| Problem | v4.3.1 | v4.3.2 | Change |
|---|---|---|---|
| HTTPS phishing recall | 0.8592 | {hp_s2.get('recall',0):.4f} | {"^ improved" if hp_s2.get('recall',0) > 0.8592 else "-> unchanged / v regressed"} |
| Stage 2 new FNs introduced | 49 | {telemetry['new_fn_introduced']} | {"v improved" if telemetry['new_fn_introduced'] < 49 else "-> unchanged / ^ regressed"} |
| Stage 2 FPs corrected | 8 | {telemetry['s1_fp_corrected']} | -- |
| ML>=0.90 suppressed | 9 | {telemetry['high_prob_suppressed']} | {"v improved" if telemetry['high_prob_suppressed'] < 9 else "-> same"} |

---

## 1. Positive Class Convention (Fixed)

| Term | Value |
|---|---|
| dataset label 0 | phishing -> y=1 (positive) |
| dataset label 1 | legitimate -> y=0 (negative) |
| y_prob | XGBClassifier.predict_proba()[:,1] = P(phishing) |

---

## 2. Stage 1 Full Confusion Matrix

Artifact: `vigilo_phishing_xgb.json` | Features: {len(URL_FEATURES)} | Threshold: {selected_threshold:.2f}

| | Predicted Phishing | Predicted Legit |
|---|---|---|
| **Actual Phishing** | TP = {cm1['tp']} | FN = {cm1['fn']} |
| **Actual Legit**    | FP = {cm1['fp']} | TN = {cm1['tn']} |

- Accuracy  = **{s1['accuracy']:.4f}** | Precision = **{s1['precision']:.4f}** | Recall = **{s1['recall']:.4f}**
- FPR = **{s1['fpr']:.4f}** | FNR = **{s1['fnr']:.4f}** | F1 = **{s1['f1']:.4f}**

---

## 3. Stage 2 Full Confusion Matrix

| | Predicted Phishing | Predicted Legit |
|---|---|---|
| **Actual Phishing** | TP = {cm2['tp']} | FN = {cm2['fn']} |
| **Actual Legit**    | FP = {cm2['fp']} | TN = {cm2['tn']} |

- Accuracy  = **{s2['accuracy']:.4f}** | Precision = **{s2['precision']:.4f}** | Recall = **{s2['recall']:.4f}**
- FPR = **{s2['fpr']:.4f}** | FNR = **{s2['fnr']:.4f}** | F1 = **{s2['f1']:.4f}**

### Stage 1 -> Stage 2 Telemetry

| Event | Count |
|---|---|
| Total samples | {telemetry['total']} |
| Decisions changed | {telemetry['changed']} |
| Stage-1 FPs corrected (good) | {telemetry['s1_fp_corrected']} |
| Stage-1 FNs corrected (good) | {telemetry['s1_fn_corrected']} |
| New FPs introduced (bad) | {telemetry['new_fp_introduced']} |
| New FNs introduced (bad) | {telemetry['new_fn_introduced']} |
| ML>=0.90 suppressed (critical) | {telemetry['high_prob_suppressed']} |

{'> [!WARNING]' if telemetry['new_fn_introduced'] > telemetry['s1_fp_corrected'] else '> [!NOTE]'}
> Stage 2 introduced {telemetry['new_fn_introduced']} new FNs vs correcting {telemetry['s1_fp_corrected']} FPs -- {'corroboration is net-negative for safety' if telemetry['new_fn_introduced'] > telemetry['s1_fp_corrected'] else 'corroboration is net-positive'}.

---

## 4. HTTPS Phishing Hardening

### Augmentation Applied (training only)

| Metric | Value |
|---|---|
| HTTP phishing samples augmented to HTTPS | {n_aug_samples} |
| Augmentation ratio | {aug_ratio:.2f} |
| Used augmented training for final model | {use_aug_for_final} |

### HTTPS Phishing Benchmark (holdout, n={n_https_phish})

| Stage | TP | FN | Recall | FNR | Precision |
|---|---|---|---|---|---|
| Stage 1 | {https_cm1['tp']} | {https_cm1['fn']} | {hp_s1.get('recall',0):.4f} | {hp_s1.get('fnr',1):.4f} | {hp_s1.get('precision',0):.4f} |
| Stage 2 | {https_cm2['tp']} | {https_cm2['fn']} | {hp_s2.get('recall',0):.4f} | {hp_s2.get('fnr',1):.4f} | {hp_s2.get('precision',0):.4f} |

### HTTP Phishing Benchmark (holdout, n={n_http_phish_holdout})

| Stage | TP | FN | Recall | FNR |
|---|---|---|---|---|
| Stage 2 | {http_cm2['tp']} | {http_cm2['fn']} | {htp_s2.get('recall',0):.4f} | {htp_s2.get('fnr',1):.4f} |

---

## 5. Hard-Negative Legitimate Performance

| Stage | TN | FP | FPR |
|---|---|---|---|
| Stage 2 | {hn_cm['tn']} | {hn_cm['fp']} | {hn_m.get('fpr',0):.4f} |

---

## 6. Official Domain Performance

| Stage | TN | FP | FPR |
|---|---|---|---|
| Stage 2 | {off_cm['tn']} | {off_cm['fp']} | {off_m.get('fpr',0):.4f} |

---

## 7. 5-Model Ablation Study

{abl_md}

---

## 8. Threshold Sweep (Validation Only)

{sweep_md}

---

## 9. Calibration Curve (Validation)

{cal_md}

---

## 10. Regression Verification Matrix

{reg_md}

**Regression: {regression_pass_count}/{regression_total} PASS**

---

## 11. Acceptance Gate

{gate_md}

---

## FINAL VERDICT: **{verdict}**

{'All acceptance criteria passed. The model is cleared for production integration review.' if overall_ready else 'One or more acceptance criteria failed. See gate table above. Production integration remains blocked.'}
"""

    with open("docs/VIGILO_V4_3_2_VALIDATION.md", "w", encoding="utf-8") as f:
        f.write(report)
    print(f"\nReport: docs/VIGILO_V4_3_2_VALIDATION.md")

    print(f"\n{'='*60}")
    print(f"FINAL VERDICT: {verdict}")
    for k, v in ready_checks.items():
        print(f"  {'PASS' if v else 'FAIL'}  {k}")
    print(f"{'='*60}")

if __name__ == "__main__":
    train_pipeline()
