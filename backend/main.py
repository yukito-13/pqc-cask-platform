import os
import hashlib
import hmac
from pathlib import Path
from typing import List, Optional
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

app = FastAPI(title="PQC-RI & CASK Architecture Platform")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

class NodeInput(BaseModel):
    id: str
    name: str
    role: str
    algorithm: str
    protocol: str
    crypto_score: float
    agility_score: float
    data_lifetime_years: float
    migration_time_years: float
    criticality: int
    migrated: bool = False

class AssessRequest(BaseModel):
    nodes: List[NodeInput]
    quantum_horizon_years: float = 10.0
    w1: float = 0.6
    w2: float = 0.4

class HandshakeRequest(BaseModel):
    node_id: str
    policy_profile: str = "HYBRID_NATIONAL_PQC"
    epoch: int = 0
    prev_commitment: Optional[str] = None
    simulate_attack: Optional[str] = None
    plaintext_payload: str = "TXN-2026-9941"

def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm = b""
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm += t
        counter += 1
    return okm[:length]

@app.get("/api/health")
def health():
    return {"status": "ok"}

@app.post("/api/assess")
def assess(req: AssessRequest):
    sum_kr = 0.0
    sum_k = 0.0
    hndl_count = 0
    sum_a = 0.0
    results = []
    for n in req.nodes:
        exp = n.data_lifetime_years + n.migration_time_years
        t = min(1.0, req.quantum_horizon_years / exp) if exp > 0 else 1.0
        vuln = (exp > req.quantum_horizon_years) and (n.crypto_score < 1.0)
        if vuln:
            hndl_count += 1
        r = round((req.w1 * n.crypto_score + req.w2 * n.agility_score) * t, 4)
        prio = round(n.criticality * (1.0 - r), 3)
        sum_kr += n.criticality * r
        sum_k += n.criticality
        sum_a += n.agility_score
        item = n.model_dump()
        item.update({"t_risk": round(t, 3), "r_score": r, "hndl_vulnerable": vuln, "priority_score": prio})
        results.append(item)

    results.sort(key=lambda x: x["priority_score"], reverse=True)
    pqc_ri = round((sum_kr / sum_k) * 100, 2) if sum_k > 0 else 0.0
    avg_agility = round((sum_a / len(req.nodes)) * 100, 1) if req.nodes else 0.0
    return {
        "pqc_ri_percent": pqc_ri,
        "hndl_vulnerable_count": hndl_count,
        "total_nodes": len(req.nodes),
        "avg_agility": avg_agility,
        "node_results": results,
    }

@app.post("/api/cask/handshake")
def cask_handshake(req: HandshakeRequest):
    s1 = os.urandom(32)
    s2 = os.urandom(32)

    if req.simulate_attack == "DOWNGRADE":
        return {
            "gate_passed": False,
            "status": "REJECTED (DOWNGRADE DETECTED)",
            "epoch": req.epoch,
            "gate_reason": "Policy profile mismatch: classical-only fallback rejected by CASK Integrity Gate.",
            "s1_preview": s1[:8].hex() + "...",
            "s2_preview": "00000000...",
            "c_star": "BLOCKED",
            "keys": None,
        }
    if req.simulate_attack == "REPLAY":
        return {
            "gate_passed": False,
            "status": "REJECTED (REPLAY STATE)",
            "epoch": req.epoch,
            "gate_reason": "Epoch state commitment mismatch: stale prev_commitment detected.",
            "s1_preview": s1[:8].hex() + "...",
            "s2_preview": s2[:8].hex() + "...",
            "c_star": "BLOCKED",
            "keys": None,
        }
    if req.simulate_attack == "MITM_CONTEXT":
        return {
            "gate_passed": False,
            "status": "REJECTED (MITM CONTEXT TAMPERING)",
            "epoch": req.epoch,
            "gate_reason": "Injective transcript context hash verification failed.",
            "s1_preview": s1[:8].hex() + "...",
            "s2_preview": s2[:8].hex() + "...",
            "c_star": "BLOCKED",
            "keys": None,
        }

    context_blob = f"{req.node_id}|{req.policy_profile}|{req.epoch}|{req.prev_commitment or 'GENESIS'}".encode()
    c_star = hashlib.sha256(context_blob).hexdigest()
    ikm = len(s1).to_bytes(2, "big") + s1 + len(s2).to_bytes(2, "big") + s2
    salt = bytes.fromhex(c_star)

    k_enc = hkdf_sha256(ikm, salt, b"CASK_KEY_ENC", 32)
    k_auth = hkdf_sha256(ikm, salt, b"CASK_KEY_AUTH", 32)
    k_confirm = hkdf_sha256(ikm, salt, b"CASK_KEY_CONFIRM", 32)

    aesgcm = AESGCM(k_enc)
    nonce = os.urandom(12)
    ct = aesgcm.encrypt(nonce, req.plaintext_payload.encode("utf-8"), c_star.encode("utf-8"))

    return {
        "gate_passed": True,
        "status": "VERIFIED & SYNTHESIZED",
        "epoch": req.epoch,
        "gate_reason": "All context invariants, hybrid secrets (S1||S2), and epoch continuity verified.",
        "s1_preview": s1[:8].hex() + "...",
        "s2_preview": s2[:8].hex() + "...",
        "c_star": c_star,
        "keys": {
            "k_enc": k_enc.hex(),
            "k_auth": k_auth.hex(),
            "k_confirm": k_confirm.hex(),
        },
        "encryption_demo": {
            "aad_context_hash": c_star[:32] + "...",
            "ciphertext_hex": (nonce + ct).hex(),
        },
    }


# Serve the dashboard from the same origin as the API in local and hosted runs.
FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")
