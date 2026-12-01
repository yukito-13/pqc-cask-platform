from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from .crypto_catalog import CRYPTO_CATALOG
from .models import AssessmentRequest, AssessmentResponse, CaskHandshakeRequest
from .readiness import evaluate_infrastructure
from .cask_engine import run_cask_pipeline

app = FastAPI(
    title="PQC-RI & CASK Architecture API",
    description="API системы оценки готовности к постквантовой криптографии и конвейера CASK",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/catalog")
def get_crypto_catalog():
    return {"catalog": CRYPTO_CATALOG}


@app.post("/api/assess", response_model=AssessmentResponse)
def assess_readiness(payload: AssessmentRequest):
    return evaluate_infrastructure(payload)


@app.post("/api/cask/handshake")
def execute_cask(payload: CaskHandshakeRequest):
    return run_cask_pipeline(payload)
