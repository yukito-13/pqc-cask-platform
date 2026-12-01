import os
import struct
import hashlib
from typing import Dict, Any
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .models import CaskHandshakeRequest


def length_prefixed_encode(*fields: bytes) -> bytes:
    encoded = bytearray()
    for field in fields:
        encoded.extend(struct.pack(">I", len(field)))
        encoded.extend(field)
    return bytes(encoded)


def run_cask_pipeline(req: CaskHandshakeRequest) -> Dict[str, Any]:
    priv_a = x25519.X25519PrivateKey.generate()
    priv_b = x25519.X25519PrivateKey.generate()
    s1_classic = priv_a.exchange(priv_b.public_key())

    if req.simulate_attack == "DOWNGRADE":
        s2_pqc = b""
        offered_algorithms = "X25519-ONLY (DOWNGRADED)"
    else:
        s2_pqc = os.urandom(32)
        offered_algorithms = (
            "OID:1.3.6.1.4.1.41281.1+FIPS203.ML-KEM-768"
            if req.policy_profile == "HYBRID_NATIONAL_PQC"
            else "FIPS203.ML-KEM-768"
        )

    context_bytes = f"node={req.node_id};epoch={req.epoch};nonce={os.urandom(8).hex()}".encode()
    transcript_bytes = f"ClientHello({offered_algorithms})||ServerHello(TLS1.3-CASK)".encode()
    policy_bytes = f"POLICY={req.policy_profile};REQUIRE_HYBRID=TRUE".encode()

    encoded_ctp = length_prefixed_encode(context_bytes, transcript_bytes, policy_bytes)

    if req.simulate_attack == "MITM_CONTEXT":
        tampered_transcript = b"ClientHello(RSA-2048)||ServerHello(TLS1.2)"
        encoded_ctp = length_prefixed_encode(context_bytes, tampered_transcript, policy_bytes)

    if req.epoch == 0:
        c_star = hashlib.sha256(encoded_ctp).digest()
    else:
        if req.simulate_attack == "REPLAY" or not req.prev_commitment:
            prev_bytes = b"\x00" * 32
        else:
            prev_bytes = bytes.fromhex(req.prev_commitment)
        c_star = hashlib.sha256(prev_bytes + encoded_ctp).digest()

    c_star_hex = c_star.hex()

    gate_passed = True
    gate_reason = "OK: Политика P выполнена, все источники секрета подтверждены."

    if req.policy_profile in ("HYBRID_NATIONAL_PQC", "STRICT_PQC_LEVEL3") and len(s2_pqc) != 32:
        gate_passed = False
        gate_reason = "BLOCKED [Downgrade Resistance]: Политика требует PQC-источник S2 (ML-KEM-768), но он отсутствует."
    elif req.simulate_attack == "MITM_CONTEXT":
        gate_passed = False
        gate_reason = "BLOCKED [Context Binding]: Обнаружено расхождение криптографического обязательства C* с политикой P."
    elif req.epoch > 0 and (req.simulate_attack == "REPLAY" or not req.prev_commitment):
        gate_passed = False
        gate_reason = "BLOCKED [Session State Continuity]: Нарушена цепочка состояний C*_{t-1} -> C*_t (Replay/Rollback)."

    if not gate_passed:
        return {
            "status": "REJECTED",
            "gate_passed": False,
            "gate_reason": gate_reason,
            "epoch": req.epoch,
            "c_star": c_star_hex,
            "s1_preview": s1_classic.hex()[:24] + "...",
            "s2_preview": "EMPTY / BLOCKED",
            "keys": None,
            "encryption_demo": None,
        }

    salt = hashlib.sha256(b"CASK-SALT-V1").digest()
    ikm = s1_classic + s2_pqc

    k0 = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=c_star + b"CASK-MASTER",
    ).derive(ikm)

    k_enc = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"ENCRYPTION").derive(k0)
    k_auth = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"AUTHENTICATION").derive(k0)
    k_confirm = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"CONFIRMATION").derive(k0)

    aesgcm = AESGCM(k_enc)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, req.plaintext_payload.encode("utf-8"), c_star)

    return {
        "status": "ESTABLISHED",
        "gate_passed": True,
        "gate_reason": gate_reason,
        "epoch": req.epoch,
        "c_star": c_star_hex,
        "s1_preview": s1_classic.hex()[:24] + "...",
        "s2_preview": s2_pqc.hex()[:24] + "...",
        "keys": {
            "k_enc": k_enc.hex(),
            "k_auth": k_auth.hex(),
            "k_confirm": k_confirm.hex(),
        },
        "encryption_demo": {
            "algorithm": "AES-256-GCM (Key derived via CASK Hybrid)",
            "aad_context_hash": c_star_hex[:32] + "...",
            "nonce_hex": nonce.hex(),
            "ciphertext_hex": ciphertext.hex(),
            "ciphertext_bytes": len(ciphertext),
        },
    }
