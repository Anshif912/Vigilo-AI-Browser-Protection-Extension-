from typing import Dict, Any
from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session
from sqlalchemy import text
from database.db import get_db
from ml.ml_inference_service import MLInferenceService

router = APIRouter(prefix="/api/health", tags=["Health & Status"])

@router.get("", response_model=Dict[str, Any])
def get_health_status(db: Session = Depends(get_db)):
    db_status = "connected"
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        db_status = "error"

    ml_service = MLInferenceService()
    ml_loaded = bool(getattr(ml_service, "model_loaded", False))
    ml_status = "loaded" if ml_loaded else "unavailable"

    is_healthy = (db_status == "connected") and ml_loaded
    payload = {
        "status": "healthy" if is_healthy else "degraded",
        "database": db_status,
        "ml_model": ml_status,
        "pipeline": "operational" if is_healthy else "degraded",
        "version": "2.5"
    }

    if not is_healthy:
        return JSONResponse(status_code=503, content=payload)
    return payload
