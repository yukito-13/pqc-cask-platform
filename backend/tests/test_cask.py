from app.models import CaskHandshakeRequest
from app.cask_engine import run_cask_pipeline, length_prefixed_encode


def test_injective_encoding_prevents_boundary_collision():
    e1 = length_prefixed_encode(b"ab", b"c", b"d")
    e2 = length_prefixed_encode(b"a", b"bc", b"d")
    assert e1 != e2


def test_normal_handshake_and_key_separation():
    res = run_cask_pipeline(CaskHandshakeRequest(node_id="gw-1", epoch=0))
    assert res["gate_passed"] is True
    keys = res["keys"]
    assert len({keys["k_enc"], keys["k_auth"], keys["k_confirm"]}) == 3


def test_downgrade_attack_blocked():
    res = run_cask_pipeline(CaskHandshakeRequest(node_id="gw-1", epoch=0, simulate_attack="DOWNGRADE"))
    assert res["gate_passed"] is False
    assert res["keys"] is None


def test_rekeying_continuity_and_replay_blocked():
    ep0 = run_cask_pipeline(CaskHandshakeRequest(node_id="gw-1", epoch=0))
    ep1 = run_cask_pipeline(CaskHandshakeRequest(node_id="gw-1", epoch=1, prev_commitment=ep0["c_star"]))
    assert ep1["gate_passed"] is True

    replay = run_cask_pipeline(CaskHandshakeRequest(node_id="gw-1", epoch=1, simulate_attack="REPLAY"))
    assert replay["gate_passed"] is False
