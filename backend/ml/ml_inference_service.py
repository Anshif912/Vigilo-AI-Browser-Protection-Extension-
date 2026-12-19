import os
import json
import numpy as np
import pandas as pd
from xgboost import XGBClassifier
from typing import Dict, Any, List, Optional

class MLInferenceService:
    _instance = None

    def __new__(cls, *args, **kwargs):
        if not cls._instance:
            cls._instance = super(MLInferenceService, cls).__new__(cls, *args, **kwargs)
            cls._instance._initialized = False
        return cls._instance

    def __init__(self):
        if self._initialized:
            return

        self.model_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "models"))
        self.model_path = os.path.join(self.model_dir, "vigilo_phishing_xgb.json")
        self.schema_path = os.path.join(self.model_dir, "feature_schema.json")

        self.xgb_model = XGBClassifier()
        self.model_loaded = False
        self.url_features = []
        self.threshold = 0.25
        self.version = "v4.3.2"

        self.load_model_and_schema()
        self._initialized = True

    def load_model_and_schema(self):
        # 1. Load Feature Schema & Threshold
        if os.path.exists(self.schema_path):
            try:
                with open(self.schema_path, "r", encoding="utf-8") as f:
                    schema_data = json.load(f)
                    self.url_features = schema_data.get("url_features", [])
                    self.threshold = schema_data.get("threshold", 0.25)
                    self.version = schema_data.get("version", "v4.3.2")
            except Exception as e:
                print(f"[MLInferenceService] Error loading schema: {e}")
        else:
            print(f"[MLInferenceService] Warning: Schema not found at {self.schema_path}")

        # 2. Load XGBoost Model
        if os.path.exists(self.model_path):
            try:
                self.xgb_model.load_model(self.model_path)
                self.model_loaded = True
                print(f"[MLInferenceService] Model v{self.version} loaded successfully from {self.model_path}. Threshold: {self.threshold}")
            except Exception as e:
                print(f"[MLInferenceService] Error loading model file: {e}")
                self.model_loaded = False
        else:
            print(f"[MLInferenceService] Warning: Model file not found at {self.model_path}")
            self.model_loaded = False

    def predict(self, features: Dict[str, Any]) -> Dict[str, Any]:
        """
        Performs ML inference using the provided feature dictionary.
        Enforces feature ordering parity and safety checks.
        """
        if not self.model_loaded:
            return {
                "enabled": False,
                "status": "UNAVAILABLE",
                "model_version": self.version,
                "phishing_probability": 0.0,
                "prediction": "legitimate",
                "threshold": self.threshold,
                "top_features": []
            }

        try:
            # Enforce feature order and check feature parity
            feat_vector = []
            for f in self.url_features:
                if f not in features:
                    raise ValueError(f"Inference feature set missing required schema feature '{f}'")
                feat_vector.append(features[f])

            pred_df = pd.DataFrame([feat_vector], columns=self.url_features)

            # Predict probability
            phishing_probability = float(self.xgb_model.predict_proba(pred_df)[0, 1])

            prediction_label = "phishing" if phishing_probability >= self.threshold else "legitimate"

            # Feature contribution explanation (Top 3 importances)
            top_features = []
            try:
                importances = self.xgb_model.feature_importances_
                feat_imp_pairs = [
                    {"feature": f, "value": features.get(f, "N/A"), "importance": float(imp)}
                    for f, imp in zip(self.url_features, importances)
                ]
                top_features = sorted(feat_imp_pairs, key=lambda x: x["importance"], reverse=True)[:3]
            except Exception:
                pass

            return {
                "enabled": True,
                "status": "SUCCESS",
                "model_version": self.version,
                "phishing_probability": phishing_probability,
                "prediction": prediction_label,
                "threshold": self.threshold,
                "top_features": top_features
            }
        except Exception as e:
            print(f"[MLInferenceService] Inference error: {e}")
            return {
                "enabled": False,
                "status": "ERROR",
                "model_version": self.version,
                "phishing_probability": 0.0,
                "prediction": "legitimate",
                "threshold": self.threshold,
                "top_features": []
            }
