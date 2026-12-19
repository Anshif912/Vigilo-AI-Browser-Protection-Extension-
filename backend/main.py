import os
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from database.db import init_db
from routers.analyze import router as analyze_router
from routers.threats import router as threats_router
from routers.campaigns import router as campaigns_router
from routers.stats import router as stats_router
from routers.health import router as health_router
from routers.ml_analyze import router as ml_analyze_router

app = FastAPI(
    title="Vigilo Threat Intelligence API",
    description="Real-Time AI Browser Protection & Cyber Threat Intelligence Engine API",
    version="2.5.0"
)

# Enable CORS for Extension & SOC Dashboard (no wildcard origins with credentials)
def _resolve_allowed_origins() -> list[str]:
    raw_origins = os.getenv("ALLOWED_ORIGINS", "")
    parsed = [
        o.strip().rstrip("/")
        for o in raw_origins.split(",")
        if o.strip() and o.strip() != "*"
    ]
    if parsed:
        return parsed

    env_mode = os.getenv("VIGILO_ENV", os.getenv("ENV", "")).strip().lower()
    if env_mode in ("dev", "development", "local"):
        return [
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost:3000",
            "http://127.0.0.1:3000",
        ]

    print("[Vigilo CORS] ALLOWED_ORIGINS is not configured; denying all cross-origin requests.")
    return []

app.add_middleware(
    CORSMiddleware,
    allow_origins=_resolve_allowed_origins(),
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"],
)

# Register routers
app.include_router(analyze_router)
app.include_router(threats_router)
app.include_router(campaigns_router)
app.include_router(stats_router)
app.include_router(health_router)
app.include_router(ml_analyze_router)

@app.on_event("startup")
def on_startup():
    init_db()
    # Pre-load ML model once at backend startup
    from ml.ml_inference_service import MLInferenceService
    MLInferenceService()
    print("[Vigilo] Threat Intelligence Enhancement Engine active & ready.")

@app.get("/")
def root():
    return {
        "service": "Vigilo Threat Intelligence Platform API",
        "status": "Online",
        "version": "2.5.0"
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=False)
