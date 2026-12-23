import os
import sys
import pandas as pd
import numpy as np
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from typing import Dict, Any, List, Optional
from xgboost import XGBClassifier
from utils.rate_limiter import enforce_analysis_rate_limit

# Inject backend path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from ml.feature_schema import URL_FEATURES, ALL_FEATURES
from ml.feature_extractor import extract_url_features, extract_page_features

router = APIRouter(prefix="/api/ml/analyze-url", tags=["Machine Learning Phishing Protection"])

# Resolve models paths
MODELS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "ml", "models"))
model_url_path = os.path.join(MODELS_DIR, "vigilo_phishing_xgb.json")
model_full_path = os.path.join(MODELS_DIR, "vigilo_phishing_full_xgb.json")
metadata_path = os.path.join(MODELS_DIR, "model_metadata.json")

# Load models
xgb_url = XGBClassifier()
if os.path.exists(model_url_path):
    xgb_url.load_model(model_url_path)
else:
    print(f"[Warning] ML URL-only model file not found at {model_url_path}")

xgb_full = XGBClassifier()
if os.path.exists(model_full_path):
    xgb_full.load_model(model_full_path)
else:
    print(f"[Warning] ML Full-page model file not found at {model_full_path}")

# Load feature importances from metadata if available
model_metadata = {}
if os.path.exists(metadata_path):
    try:
        with open(metadata_path, "r", encoding="utf-8") as f:
            import json
            model_metadata = json.load(f)
    except Exception:
        pass

class MLAnalyzeRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048, example="https://google.com")
    html: Optional[str] = Field(None, max_length=200000, description="Optional raw HTML content of the page for DOM feature analysis")

class FeatureExplanation(BaseModel):
    feature: str
    value: Any
    importance: float

class MLAnalyzeResponse(BaseModel):
    url: str
    prediction: str = Field(..., description="legitimate or phishing")
    phishing_probability: float = Field(..., description="Raw probability score of phishing risk (0.0 to 1.0)")
    features_extracted: Dict[str, Any] = Field(..., description="The features extracted from the URL and HTML")
    top_features: List[FeatureExplanation] = Field(..., description="Explanation list containing top features driving prediction")
    decision_state: Optional[str] = Field("UNVERIFIED", description="VIGILO v4.3 decision state")
    block_decision: Optional[int] = Field(0, description="VIGILO v4.3 block decision (0 or 1)")

@router.post("", response_model=MLAnalyzeResponse, dependencies=[Depends(enforce_analysis_rate_limit)])
def analyze_url_ml(request: MLAnalyzeRequest) -> MLAnalyzeResponse:
    if not os.path.exists(model_url_path):
        raise HTTPException(status_code=500, detail="ML phishing model is not currently deployed.")
        
    try:
        # 1. Extract URL features
        url_feats = extract_url_features(request.url)
        
        # Determine mode based on html presence
        use_dom = request.html is not None and len(request.html.strip()) > 0
        
        if use_dom:
            if not os.path.exists(model_full_path):
                raise HTTPException(status_code=500, detail="ML URL+DOM model is not currently deployed.")
            if xgb_full.get_booster().num_features() != len(ALL_FEATURES):
                raise HTTPException(
                    status_code=503,
                    detail="HTML inference is unavailable because the deployed full DOM model feature schema is incompatible."
                )
            # Extract DOM features
            dom_feats = extract_page_features(request.html, request.url)
            
            # Combine all features
            combined_feats = {}
            combined_feats.update(url_feats)
            combined_feats.update(dom_feats)
            
            # Vector matching schema order
            feat_vector = [combined_feats.get(f, np.nan) for f in ALL_FEATURES]
            pred_df = pd.DataFrame([feat_vector], columns=ALL_FEATURES)
            
            prob_legit = float(xgb_full.predict_proba(pred_df)[0, 1])
            phishing_probability = 1.0 - prob_legit
            features_dict = {f: combined_feats[f] for f in ALL_FEATURES if f in combined_feats}
            
            # Feature explanation
            full_importances = xgb_full.feature_importances_
            feat_imp_pairs = [
                {"feature": f, "value": combined_feats.get(f, "N/A"), "importance": float(imp)}
                for f, imp in zip(ALL_FEATURES, full_importances)
            ]
            top_explanations = sorted(feat_imp_pairs, key=lambda x: x["importance"], reverse=True)[:3]
            
        else:
            # URL-only features mode
            feat_vector = [url_feats[f] for f in URL_FEATURES]
            pred_df = pd.DataFrame([feat_vector], columns=URL_FEATURES)
            
            prob_legit = float(xgb_url.predict_proba(pred_df)[0, 1])
            phishing_probability = 1.0 - prob_legit
            features_dict = {f: url_feats[f] for f in URL_FEATURES if f in url_feats}
            
            # Feature explanation
            url_importances = xgb_url.feature_importances_
            feat_imp_pairs = [
                {"feature": f, "value": url_feats.get(f, "N/A"), "importance": float(imp)}
                for f, imp in zip(URL_FEATURES, url_importances)
            ]
            top_explanations = sorted(feat_imp_pairs, key=lambda x: x["importance"], reverse=True)[:3]
            
        # VIGILO v4.3 decision states mapping helper
        def get_decision_state_live(features: dict, p_phish: float, threshold: float = 0.5) -> dict:
            evidence_groups = {
                "DOMAIN": 0, "BRAND": 0, "PATH": 0, "QUERY": 0, "ML": 1 if p_phish >= threshold else 0
            }
            if features.get("domain_hyphen_count", 0) >= 3:
                evidence_groups["DOMAIN"] = 1
            if features.get("is_domain_ip", 0) == 1:
                evidence_groups["DOMAIN"] = 1
            if features.get("homograph_detected", 0) == 1:
                evidence_groups["DOMAIN"] = 1
            if features.get("punycode_detected", 0) == 1:
                evidence_groups["DOMAIN"] = 1
                
            if features.get("brand_impersonation_in_domain", 0) == 1:
                evidence_groups["BRAND"] = 1
            if features.get("brand_impersonation_in_subdomain", 0) == 1:
                evidence_groups["BRAND"] = 1
                
            if features.get("credential_keyword_in_path", 0) == 1:
                evidence_groups["PATH"] = 1
            if features.get("brand_keyword_in_path", 0) == 1:
                evidence_groups["PATH"] = 1
                
            if features.get("brand_keyword_in_query", 0) == 1:
                evidence_groups["QUERY"] = 1
            if features.get("redirect_parameter_in_query", 0) == 1:
                evidence_groups["QUERY"] = 1
            if features.get("external_url_parameter_in_query", 0) == 1:
                evidence_groups["QUERY"] = 1
                
            independent_groups = sum(evidence_groups.values())
            
            if p_phish >= threshold:
                if independent_groups >= 3:
                    state = "CRITICAL"
                elif independent_groups == 2:
                    state = "HIGH_RISK"
                else:
                    state = "SUSPICIOUS" if p_phish >= 0.65 else "LOW_RISK"
            else:
                if p_phish >= 0.35 and evidence_groups["BRAND"] == 1:
                    state = "SUSPICIOUS"
                else:
                    state = "SAFE"
                    
            block_decision = 1 if state in ["HIGH_RISK", "CRITICAL"] else 0
            return {"state": state, "block_decision": block_decision}
            
        prediction_label = "phishing" if phishing_probability >= 0.5 else "legitimate"
        decision_info = get_decision_state_live(features_dict, phishing_probability, 0.35)
        
        return MLAnalyzeResponse(
            url=request.url,
            prediction=prediction_label,
            phishing_probability=phishing_probability,
            features_extracted=features_dict,
            top_features=[FeatureExplanation(**item) for item in top_explanations],
            decision_state=decision_info["state"],
            block_decision=decision_info["block_decision"]
        )
        
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Inference error: {str(e)}")
