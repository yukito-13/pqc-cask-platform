from pydantic import BaseModel, Field
from typing import List, Optional, Literal


class InfrastructureNode(BaseModel):
    id: str
    name: str
    role: str
    algorithm: str
    protocol: str
    crypto_score: float = Field(..., ge=0.0, le=1.0)
    agility_score: float = Field(..., ge=0.0, le=1.0)
    data_lifetime_years: int = Field(..., ge=1, le=100)
    migration_time_years: float = Field(..., ge=0.1, le=10.0)
    criticality: int = Field(..., ge=1, le=5)
    migrated: bool = False


class AssessmentRequest(BaseModel):
    nodes: List[InfrastructureNode]
    quantum_horizon_years: int = Field(default=10, ge=3, le=30)
    w1: float = Field(default=0.6, ge=0.0, le=1.0)
    w2: float = Field(default=0.4, ge=0.0, le=1.0)


class NodeAssessmentResult(BaseModel):
    id: str
    name: str
    algorithm: str
    c_score: float
    a_score: float
    t_risk: float
    r_score: float
    hndl_vulnerable: bool
    priority_score: float
    migrated: bool


class AssessmentResponse(BaseModel):
    pqc_ri_percent: float
    hndl_vulnerable_count: int
    total_nodes: int
    avg_agility: float
    node_results: List[NodeAssessmentResult]


class CaskHandshakeRequest(BaseModel):
    node_id: str
    policy_profile: Literal[
        "HYBRID_NATIONAL_PQC",
        "STRICT_PQC_LEVEL3",
        "LEGACY_COMPAT"
    ] = "HYBRID_NATIONAL_PQC"
    epoch: int = Field(default=0, ge=0)
    prev_commitment: Optional[str] = None
    simulate_attack: Optional[Literal["DOWNGRADE", "REPLAY", "MITM_CONTEXT"]] = None
    plaintext_payload: str = "TXN-2026-88412 | AMOUNT: 15400.00 UZS | STATUS: APPROVED"
